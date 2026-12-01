//! The OS boundary of a turn's shell command (VIBE-3915): the whole of the
//! program `hv-shell-boundary`, and the spawner's half of its status pipe.
//!
//! The node's shell port runs `hv-shell-boundary <plan> -- <shell> <args>` in
//! place of the shell. The program:
//!
//! 1. judges and makes the plan's made folders (each must sit in a folder
//!    that is the person's own and that no one else can write), makes each
//!    absent hidden folder (P3, `program`'s `make_hidden`), refuses a home
//!    whose folder the person can write, makes each absent start file and
//!    folder the plan names and completes bash's login chain (member 2a,
//!    part 2), and resolves every path once;
//! 2. calls `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)`, maps the
//!    person's uid and gid to themselves (`setgroups` denied, so the
//!    person's supplementary groups stay), then opens every resolved path
//!    again from `/`, one component at a time with `O_PATH | O_NOFOLLOW`,
//!    refusing a link found on the way (a swap after the resolve);
//! 3. forks once. The child is pid 1 of the new pid namespace. It makes `/`
//!    private, mounts a fresh `/proc`, then mounts on each held descriptor
//!    (`/proc/self/fd/N`), deepest first: pins bound onto themselves,
//!    hidden folders covered with an empty read-only tmpfs, hidden files
//!    with `/dev/null`, allow-list folders with a read-only tmpfs keeping
//!    only their named entries, read-only paths bound and made read-only
//!    with every mount below them (`mount_setattr`, `AT_RECURSIVE`). It sets
//!    this user namespace's `max_user_namespaces` and `max_mnt_namespaces`
//!    to 0, sets `no_new_privs`, applies Landlock's abstract-socket scope
//!    where the kernel has it (ABI 6, Linux 6.12 or later) and installs a
//!    seccomp filter that refuses `CLONE_NEWUSER` to `unshare` and `clone`
//!    and answers `ENOSYS` to `clone3`;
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
//! An absent hidden folder is made and covered, never skipped, except where
//! only root can make it (`$XDG_RUNTIME_DIR` before login: the named limit).
//! An absent start file or folder the plan names to make (`--make-file`,
//! `--make-folder`, `--login-chain`; member 2a, part 2) is made before any
//! namespace, as the person, in a folder judged the person's own, and then
//! bound read-only like every other read-only path: a file empty (0600), a
//! folder empty (0700), and bash's login chain completed in one order
//! (`program`'s `complete_login_chain_at`). Where the nearest existing folder
//! above a start entry is a symbolic link (a dotfile manager's
//! `~/.config -> dotfiles/config`; part 3), its target is opened once and
//! judged by that descriptor, and the entry is made through it
//! (`program`'s `hold_link_target`); the read-only bind then lands on the
//! made object itself, checked by its device and inode. Other absent hidden
//! files, read-only paths, pins and allow-list entries are
//! skipped. A path that is a symbolic link when the plan names it is
//! resolved once, so the mount covers what the link names; a link that
//! appears after that is refused.
//!
//! Member 2a, part 4. Every symbolic link on the way from `$HOME` to a
//! planned path (`~/.config -> dotfiles/config`, `~/.local -> elsewhere`) is
//! held in place: the link inode itself is bound onto itself, so the entry
//! cannot be removed, renamed or replaced from inside (`EBUSY`), and a
//! kernel that refuses that bind refuses the boundary (step `folder`, "a
//! linked folder cannot be held in place"). The per-session folders the
//! plan names (`--private-tmp`, `--private-var-tmp`, `--private-shm`) are
//! made or judged as the person's own and bound read-write onto `/tmp`,
//! `/var/tmp` and `/dev/shm`; the runtime folder (`--private-runtime`) is
//! covered with an empty tmpfs (mode 0700) the person owns, and only the
//! sockets the plan names (`--bind-in`) are bound back into it. These are
//! the last mounts, in that order (`program`'s `hold_all`).
//!
//! What this boundary does not close is the spawner's to name: the network
//! (loopback included) stays reachable, and on kernels below 6.12 so do
//! abstract Unix sockets.
//!
//! The program is single-threaded: every fork here is of a process with one
//! thread, so the child may allocate.

use std::ffi::{OsStr, OsString};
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

const HOME: &str = "--home";
const HIDE: &str = "--hide";
const HIDE_MADE: &str = "--hide-made";
const HIDE_FILE: &str = "--hide-file";
const HIDE_EXCEPT: &str = "--hide-except";
const READ_ONLY: &str = "--read-only";
const PIN: &str = "--pin";
const MAKE_FOLDER: &str = "--make-folder";
const MAKE_FILE: &str = "--make-file";
const LOGIN_CHAIN_FLAG: &str = "--login-chain";
const PRIVATE_TMP: &str = "--private-tmp";
const PRIVATE_VAR_TMP: &str = "--private-var-tmp";
const PRIVATE_SHM: &str = "--private-shm";
const PRIVATE_RUNTIME: &str = "--private-runtime";
const BIND_IN: &str = "--bind-in";

/// bash's login chain in a home, in the order a login bash looks: it reads
/// only the first of them that exists.
pub const LOGIN_CHAIN: [&str; 3] = [".bash_profile", ".bash_login", ".profile"];

/// The one line of a `~/.bash_profile` the boundary makes where none exists
/// and `~/.bash_login` does: what bash read before, made static.
pub const BASH_LOGIN_SHIM: &str = ". \"$HOME/.bash_login\"\n";

/// The one line of a `~/.bash_profile` the boundary makes where neither it
/// nor `~/.bash_login` exists (`~/.profile` then always does).
pub const PROFILE_SHIM: &str = ". \"$HOME/.profile\"\n";

/// What the boundary hides and what it keeps read-only. Every path is
/// absolute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// `$HOME`. When named, the boundary refuses (step `home`) where the
    /// folder that holds it is writable by the person, since the home itself
    /// could then be renamed.
    pub home: Option<PathBuf>,
    /// Folders covered by an empty, read-only tmpfs. An absent one is made
    /// (mode 0700) and covered, never skipped; see the module's rules.
    pub hide: Vec<PathBuf>,
    /// Folders made (mode 0700) when absent, then covered like `hide`. The
    /// folder that holds each must exist, be the person's own and be
    /// writable by no one else; otherwise the boundary refuses.
    pub hide_made: Vec<PathBuf>,
    /// Files covered by `/dev/null`. Absent ones are skipped (member 2a-ii).
    pub hide_files: Vec<PathBuf>,
    /// Folders covered by a read-only tmpfs that keeps only the named
    /// entries, each bound back read-only. Absent names are skipped.
    pub hide_except: Vec<(PathBuf, Vec<String>)>,
    /// Paths bound read-only, recursively. Absent ones are skipped
    /// (member 2a-ii).
    pub read_only: Vec<PathBuf>,
    /// Folders bound onto themselves read-write, so nothing inside the
    /// boundary can rename or remove them. Absent ones are skipped.
    pub pin: Vec<PathBuf>,
    /// Folders made empty (mode 0700) where absent, before any namespace, so
    /// the read-only bind has something to land on. Each must also be named
    /// in `read_only`. The nearest existing folder above must be judged the
    /// person's own; each missing folder down to it is made 0700.
    pub make_folders: Vec<PathBuf>,
    /// Files made empty (mode 0600) where absent, the same way. Each must
    /// also be named in `read_only`.
    pub make_files: Vec<PathBuf>,
    /// A home whose bash login chain ([`LOGIN_CHAIN`]) is completed before
    /// any namespace: `~/.profile` made empty where absent, then
    /// `~/.bash_profile` made where absent as the one static line that loads
    /// what bash read before ([`BASH_LOGIN_SHIM`] or [`PROFILE_SHIM`]).
    /// `~/.bash_login` is never made. Each of the chain must also be named in
    /// `read_only`.
    pub login_chain: Option<PathBuf>,
    /// Member 2a, part 4: the session's own folder bound read-write onto
    /// `/tmp`. Made (mode 0700) where absent, in a folder judged the
    /// person's own; an existing one must be judged the person's own (not a
    /// link, writable by no one else). Nothing is bound back into it.
    pub private_tmp: Option<PathBuf>,
    /// The session's own folder bound onto `/var/tmp`, the same way.
    pub private_var_tmp: Option<PathBuf>,
    /// The session's own folder bound onto `/dev/shm`, the same way.
    pub private_shm: Option<PathBuf>,
    /// The runtime folder (`$XDG_RUNTIME_DIR`), covered with an empty tmpfs
    /// (mode 0700) the person owns inside the namespace. Made where absent
    /// as a hidden folder is; skipped where only the system can make it.
    pub private_runtime: Option<PathBuf>,
    /// Sockets bound back in at their own paths, after the private folders
    /// and the runtime cover: each must be a socket the person owns. Absent
    /// ones are skipped.
    pub bind_in: Vec<PathBuf>,
}

/// Whether `name` may be kept by `--hide-except`: one plain entry name.
fn kept_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains(',')
}

fn absolute(flag: &OsStr, path: Option<OsString>) -> Result<PathBuf, String> {
    let Some(path) = path else {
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
    Ok(path)
}

impl Plan {
    /// The plan as the program's arguments, before its `--`.
    pub fn to_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        if let Some(home) = &self.home {
            args.push(OsString::from(HOME));
            args.push(home.as_os_str().to_owned());
        }
        for (flag, path) in [
            (LOGIN_CHAIN_FLAG, &self.login_chain),
            (PRIVATE_TMP, &self.private_tmp),
            (PRIVATE_VAR_TMP, &self.private_var_tmp),
            (PRIVATE_SHM, &self.private_shm),
            (PRIVATE_RUNTIME, &self.private_runtime),
        ] {
            if let Some(path) = path {
                args.push(OsString::from(flag));
                args.push(path.as_os_str().to_owned());
            }
        }
        for (flag, paths) in [
            (HIDE, &self.hide),
            (HIDE_MADE, &self.hide_made),
            (HIDE_FILE, &self.hide_files),
        ] {
            for path in paths {
                args.push(OsString::from(flag));
                args.push(path.as_os_str().to_owned());
            }
        }
        for (folder, names) in &self.hide_except {
            args.push(OsString::from(HIDE_EXCEPT));
            args.push(folder.as_os_str().to_owned());
            args.push(OsString::from(names.join(",")));
        }
        for (flag, paths) in [
            (READ_ONLY, &self.read_only),
            (PIN, &self.pin),
            (MAKE_FOLDER, &self.make_folders),
            (MAKE_FILE, &self.make_files),
            (BIND_IN, &self.bind_in),
        ] {
            for path in paths {
                args.push(OsString::from(flag));
                args.push(path.as_os_str().to_owned());
            }
        }
        args
    }

    /// The first path the plan makes that it does not also bind read-only:
    /// a made start file left writable would be one a command could fill in.
    fn made_but_not_read_only(&self) -> Option<PathBuf> {
        let chain = self
            .login_chain
            .iter()
            .flat_map(|home| LOGIN_CHAIN.into_iter().map(move |name| home.join(name)));
        self.make_folders
            .iter()
            .chain(&self.make_files)
            .cloned()
            .chain(chain)
            .find(|path| !self.read_only.contains(path))
    }

    /// Read the program's arguments: the plan, `--`, then the program to run
    /// and its arguments.
    ///
    /// # Errors
    ///
    /// Why the arguments are refused: an unknown flag, a flag without its
    /// path, a path that is not absolute, a second `--home`, `--login-chain`,
    /// `--private-tmp`, `--private-var-tmp`, `--private-shm` or
    /// `--private-runtime`, a `--hide-except` without its names or with a name
    /// that is not one plain entry, a path made but not named `--read-only`
    /// (a `--make-folder`, a `--make-file`, or one of a `--login-chain`'s
    /// files), no `--`, or nothing after it.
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
            let single = match flag.to_str() {
                Some(HOME) => Some(&mut plan.home),
                Some(LOGIN_CHAIN_FLAG) => Some(&mut plan.login_chain),
                Some(PRIVATE_TMP) => Some(&mut plan.private_tmp),
                Some(PRIVATE_VAR_TMP) => Some(&mut plan.private_var_tmp),
                Some(PRIVATE_SHM) => Some(&mut plan.private_shm),
                Some(PRIVATE_RUNTIME) => Some(&mut plan.private_runtime),
                _ => None,
            };
            if let Some(slot) = single {
                let path = absolute(&flag, args.next())?;
                if slot.replace(path).is_some() {
                    return Err(format!("{} is named twice", flag.to_string_lossy()));
                }
                continue;
            }
            if flag.to_str() == Some(HIDE_EXCEPT) {
                let folder = absolute(&flag, args.next())?;
                let Some(names) = args.next() else {
                    return Err(format!("--hide-except {} names no entry", folder.display()));
                };
                let names: Vec<String> = match names.to_str() {
                    Some(names) => names.split(',').map(str::to_owned).collect(),
                    None => return Err("--hide-except names an entry that is not UTF-8".into()),
                };
                if let Some(bad) = names.iter().find(|name| !kept_name(name)) {
                    return Err(format!(
                        "--hide-except {} names {bad:?}, which is not one entry",
                        folder.display()
                    ));
                }
                plan.hide_except.push((folder, names));
                continue;
            }
            let list = match flag.to_str() {
                Some(HIDE) => &mut plan.hide,
                Some(HIDE_MADE) => &mut plan.hide_made,
                Some(HIDE_FILE) => &mut plan.hide_files,
                Some(READ_ONLY) => &mut plan.read_only,
                Some(PIN) => &mut plan.pin,
                Some(MAKE_FOLDER) => &mut plan.make_folders,
                Some(MAKE_FILE) => &mut plan.make_files,
                Some(BIND_IN) => &mut plan.bind_in,
                _ => {
                    return Err(format!("unknown argument {}", flag.to_string_lossy()));
                }
            };
            list.push(absolute(&flag, args.next())?);
        }
        if let Some(path) = plan.made_but_not_read_only() {
            return Err(format!(
                "{} is made but not named --read-only",
                path.display()
            ));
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
    use super::{
        Plan, Refusal, BASH_LOGIN_SHIM, CONTAINED, LOGIN_CHAIN, NAMESPACE_FLAGS, PROFILE_SHIM,
        REFUSED_EXIT, STATUS_FD,
    };
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    use std::path::{Component, Path, PathBuf};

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
    ///
    /// The order is the boundary's: judge and make the made folders and the
    /// absent hidden ones (as the person, before any namespace), check the
    /// home's folder, make the absent start files and folders and complete
    /// the login chain (the same), resolve every path once (`canonicalize`, so a person's
    /// own link such as `~/.config -> dotfiles` is followed), unshare, map
    /// the identity, and only then open every resolved path again, component
    /// by component, without following any link ([`hold`]). Descriptors are
    /// opened after `unshare` because mount(2) refuses a mount object of
    /// another mount namespace (`check_mnt`): the descriptors must name this
    /// namespace's copies.
    fn outer(plan: &Plan, program: &[OsString], status: File) -> Result<Never, Refused> {
        match prepare(plan) {
            Ok(resolved) => after_unshare(&resolved, program, status),
            Err(refusal) => Err((status, refusal)),
        }
    }

    /// The paths, resolved once, before any namespace.
    pub(super) struct Resolved {
        hide: Vec<PathBuf>,
        hide_files: Vec<PathBuf>,
        hide_except: Vec<(PathBuf, Vec<String>)>,
        read_only: Vec<PathBuf>,
        pin: Vec<PathBuf>,
        /// Each start entry this run made: where its descriptor said it was
        /// (in `read_only` in place of the plan's path) and its (device,
        /// inode), which the held object must still have ([`hold_all`]).
        made: Vec<(PathBuf, Id)>,
        /// Part 4: each symbolic link on the way from the home to a planned
        /// path, where its entry is (its folder resolved, then its name).
        links: Vec<PathBuf>,
        /// Part 4: the per-session folders, in their order (`/tmp`,
        /// `/var/tmp`, `/dev/shm`).
        private: Vec<Private>,
        /// Part 4: the runtime folder covered with an empty tmpfs.
        runtime: Option<PathBuf>,
        /// Part 4: the sockets bound back in.
        bind_in: Vec<PathBuf>,
    }

    /// An object's (device, inode).
    type Id = (libc::dev_t, libc::ino_t);

    /// Part 4: one per-session folder, judged or made before any namespace:
    /// where its own descriptor said it was, its (device, inode), the
    /// system folder it is bound onto (resolved), and the step it refuses
    /// under.
    pub(super) struct Private {
        at: PathBuf,
        id: Id,
        onto: PathBuf,
        step: &'static str,
    }

    /// The system folder each per-session folder is bound onto, and its
    /// step.
    const PRIVATE_ONTO: [(&str, &str); 3] = [
        ("/tmp", "private_tmp"),
        ("/var/tmp", "private_var_tmp"),
        ("/dev/shm", "private_shm"),
    ];

    pub(super) fn prepare(plan: &Plan) -> Result<Resolved, Refusal> {
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        let made = make_folders(&plan.hide_made)?;
        let mut hide = Vec::with_capacity(plan.hide.len() + made.len());
        for folder in &plan.hide {
            if let Some(folder) = make_hidden(folder, uid)? {
                hide.push(folder);
            }
        }
        hide.extend(made);
        if let Some(home) = &plan.home {
            judge_home(home, uid)?;
        }
        // Member 2a, part 2: the start files exist before they are resolved,
        // so each read-only bind has something to land on. Part 3: a made
        // entry is bound where its own descriptor said it was, never where
        // its path (through a linked folder, say) leads by now.
        let made = make_start_entries(plan, uid)?;
        // Part 4: the per-session folders and the runtime folder, then the
        // links on the way, read once everything planned has been made.
        let mut private = Vec::new();
        for (dir, (onto, step)) in [&plan.private_tmp, &plan.private_var_tmp, &plan.private_shm]
            .into_iter()
            .zip(PRIVATE_ONTO)
        {
            if let Some(dir) = dir {
                private.push(make_private_folder(dir, Path::new(onto), step, uid)?);
            }
        }
        let runtime = match &plan.private_runtime {
            Some(dir) => match make_hidden(dir, uid)?.as_deref() {
                Some(at) => resolve(at)?,
                None => None,
            },
            None => None,
        };
        let mut links = match &plan.home {
            Some(home) => links_on_the_way(&planned_paths(plan), home)
                .iter()
                .map(PathBuf::as_path)
                .map(link_location)
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        links.sort();
        links.dedup();
        // Only a path that does not exist is left out; any other error
        // (EACCES behind a folder a command made unreadable, ELOOP, EIO)
        // refuses the boundary, so no cover is ever dropped silently
        // (rocket-review's F1 on 2a).
        let resolve_all = |paths: &[PathBuf]| -> Result<Vec<PathBuf>, Refusal> {
            let mut kept = Vec::with_capacity(paths.len());
            for path in paths {
                if let Some(at) = resolve(path)? {
                    kept.push(at);
                }
            }
            Ok(kept)
        };
        let mut hide_except = Vec::with_capacity(plan.hide_except.len());
        for (folder, names) in &plan.hide_except {
            if let Some(at) = resolve(folder)? {
                hide_except.push((at, names.clone()));
            }
        }
        let mut read_only = Vec::with_capacity(plan.read_only.len());
        for path in &plan.read_only {
            match made.iter().find(|entry| entry.path == *path) {
                Some(entry) => read_only.push(entry.at.clone()),
                None => {
                    if let Some(at) = resolve(path)? {
                        read_only.push(at);
                    }
                }
            }
        }
        Ok(Resolved {
            hide: resolve_all(&hide)?,
            hide_files: resolve_all(&plan.hide_files)?,
            hide_except,
            read_only,
            pin: resolve_all(&plan.pin)?,
            made: made.into_iter().map(|entry| (entry.at, entry.id)).collect(),
            links,
            private,
            runtime,
            bind_in: resolve_all(&plan.bind_in)?,
        })
    }

    fn after_unshare(
        resolved: &Resolved,
        program: &[OsString],
        status: File,
    ) -> Result<Never, Refused> {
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
        let ops = match hold_all(resolved) {
            Ok(ops) => ops,
            Err(refusal) => return Err((status, refusal)),
        };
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
            init(ops, program, status, File::from(relay_write));
        }
        // The outer process keeps no copy of the status pipe or of the held
        // descriptors: the spawner reads end of file once the namespace's
        // first process has written or died.
        drop(ops);
        drop(status);
        drop(relay_write);
        ignore_endings();
        let relayed = read_status(File::from(relay_read));
        let own = wait_for(child);
        let ended = relayed.or(own);
        end_as(ended)
    }

    /// The canonical path of `path`, or `None` when it does not exist.
    /// Every other error refuses the boundary (step `folder`): a path that
    /// exists but cannot be read (a folder above it made unreadable) would
    /// otherwise drop its cover while the shell still ran contained.
    fn resolve(path: &Path) -> Result<Option<PathBuf>, Refusal> {
        match std::fs::canonicalize(path) {
            Ok(at) => Ok(Some(at)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Refusal::new(
                "folder",
                format!("{} cannot be read to be covered ({error})", path.display()),
            )),
        }
    }

    /// Every path the plan names, as it names them: what it hides, keeps
    /// read-only, pins, makes, binds in, and the per-session folders.
    fn planned_paths(plan: &Plan) -> Vec<PathBuf> {
        let chain = plan
            .login_chain
            .iter()
            .flat_map(|home| LOGIN_CHAIN.into_iter().map(move |name| home.join(name)));
        plan.hide
            .iter()
            .chain(&plan.hide_made)
            .chain(&plan.hide_files)
            .chain(&plan.read_only)
            .chain(&plan.pin)
            .chain(plan.hide_except.iter().map(|(folder, _)| folder))
            .chain(&plan.make_folders)
            .chain(&plan.make_files)
            .chain(&plan.bind_in)
            .chain(&plan.private_tmp)
            .chain(&plan.private_var_tmp)
            .chain(&plan.private_shm)
            .chain(&plan.private_runtime)
            .cloned()
            .chain(chain)
            .collect()
    }

    /// Part 4 (P1): every entry that is a symbolic link on the way from
    /// `home` to each of `paths` under it, the path's own last name
    /// included, read with `lstat` one component at a time; once each,
    /// sorted. A link's entry sits in a folder a command can write (the
    /// home, or a pinned folder), so a cover made through it holds only
    /// while the entry itself is held in place ([`hold_all`]). A path not
    /// under `home` is not walked; the walk of a path stops at its first
    /// name that does not exist.
    pub(super) fn links_on_the_way(paths: &[PathBuf], home: &Path) -> Vec<PathBuf> {
        let mut links: Vec<PathBuf> = Vec::new();
        for path in paths {
            let Ok(below) = path.strip_prefix(home) else {
                continue;
            };
            let mut walked = home.to_path_buf();
            for part in below.components() {
                walked.push(part);
                let Ok(seen) = std::fs::symlink_metadata(&walked) else {
                    break;
                };
                if seen.file_type().is_symlink() && !links.contains(&walked) {
                    links.push(walked.clone());
                }
            }
        }
        links.sort();
        links
    }

    /// Where the entry of the link `link` is: its folder resolved, then its
    /// own name, so it can be held from `/` without following any link.
    fn link_location(link: &Path) -> Result<PathBuf, Refusal> {
        let (Some(folder), Some(name)) = (link.parent(), link.file_name()) else {
            return Err(link_refusal(
                link,
                &io::Error::new(io::ErrorKind::InvalidInput, "it has no folder above it"),
            ));
        };
        std::fs::canonicalize(folder)
            .map(|folder| folder.join(name))
            .map_err(|error| link_refusal(link, &error))
    }

    /// The fail-closed refusal of a link that cannot be held in place.
    fn link_refusal(link: &Path, error: &io::Error) -> Refusal {
        Refusal::new(
            "folder",
            format!(
                "a linked folder cannot be held in place: {} ({error})",
                link.display()
            ),
        )
    }

    /// Part 4: what the kernel's answer to holding a link entry in place
    /// means. Any error refuses the whole boundary (step `folder`): a link
    /// that is not held could be replaced from inside, and what the next
    /// login reads through it with it.
    pub(super) fn link_pin_outcome(link: &Path, answer: io::Result<()>) -> Result<(), Refusal> {
        answer.map_err(|error| link_refusal(link, &error))
    }

    /// Part 4: a per-session folder, made (mode 0700) where absent in a
    /// folder judged the person's own ([`held_parent`]), or, where it
    /// exists, judged the person's own ([`judge_and_hold`]: not a link, the
    /// person's own, writable by no one else, not sticky). Read back by its
    /// descriptor, which also says where it is; `onto` is resolved.
    pub(super) fn make_private_folder(
        dir: &Path,
        onto: &Path,
        step: &'static str,
        uid: u32,
    ) -> Result<Private, Refusal> {
        let held = match std::fs::symlink_metadata(dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (folder, name) = held_parent(dir, uid)?;
                make_one(&folder, &name, uid)
                    .map_err(|why| Refusal::new(step, format!("{}: {why}", dir.display())))?
            }
            Err(error) => return Err(Refusal::io(step, dir, &error)),
            Ok(_) => judge_and_hold(dir, uid)?,
        };
        let stat = fstat(&held).map_err(|e| Refusal::io(step, dir, &e))?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
            || stat.st_uid != uid
            || stat.st_mode & 0o1022 != 0
        {
            return Err(Refusal::new(
                step,
                format!(
                    "{} is not a folder of the person's own that no one else can write",
                    dir.display()
                ),
            ));
        }
        let at = std::fs::read_link(format!("/proc/self/fd/{}", held.as_raw_fd()))
            .map_err(|e| Refusal::io(step, dir, &e))?;
        let onto = std::fs::canonicalize(onto).map_err(|e| Refusal::io(step, onto, &e))?;
        Ok(Private {
            at,
            id: (stat.st_dev, stat.st_ino),
            onto,
            step,
        })
    }

    /// Refuse (step `home`) when the folder that holds the home is writable
    /// by the person (theirs with its write bit) or by others: the home
    /// itself could then be renamed from inside, and a pin under it with it.
    pub(super) fn judge_home(home: &Path, uid: u32) -> Result<(), Refusal> {
        let Some(parent) = home.parent() else {
            return Err(Refusal::new(
                "home",
                format!("{} has no folder above it", home.display()),
            ));
        };
        let meta = std::fs::metadata(parent).map_err(|e| Refusal::io("home", parent, &e))?;
        let writable_by_person = meta.uid() == uid && meta.mode() & 0o200 != 0;
        if writable_by_person || meta.mode() & 0o022 != 0 {
            return Err(Refusal::new(
                "home",
                format!(
                    "{} holds the home and can be written by the person or by others, so the home could be renamed",
                    parent.display()
                ),
            ));
        }
        Ok(())
    }

    /// P3: an absent hidden folder is made and covered, never skipped, so a
    /// server that makes it while the command runs (tmux, zellij, Throttle)
    /// makes it under the cover. Answers the folder to cover, or `None` for
    /// the one named limit: the nearest existing folder above is root's and
    /// writable by no one else (in practice `$XDG_RUNTIME_DIR` before login
    /// makes it), so only the system can make it.
    ///
    /// - The folder exists (any kind): covered as it is; [`hold`] refuses a
    ///   link.
    /// - Its folder exists and is sticky (`/tmp` for `/tmp/tmux-<uid>`): it
    ///   is made with `mkdirat` into a held descriptor of that folder, then
    ///   read back by descriptor: a folder, the person's own, mode 0700
    ///   exactly, else the boundary refuses.
    /// - Otherwise the nearest existing folder above must be judged the
    ///   person's own ([`judge_folder`]); each missing folder down to it is
    ///   made 0700 the same way and read back the same way.
    /// - Where the nearest existing folder above is a symbolic link (part 4,
    ///   P2), it must pass part 3's judge ([`hold_link_target`]), and the
    ///   missing folders are made 0700 in its target, through the
    ///   descriptor that judge answers.
    pub(super) fn make_hidden(folder: &Path, uid: u32) -> Result<Option<PathBuf>, Refusal> {
        if std::fs::symlink_metadata(folder).is_ok() {
            return Ok(Some(folder.to_path_buf()));
        }
        let mut missing = vec![folder];
        let mut above = folder;
        let ancestor = loop {
            let Some(parent) = above.parent() else {
                return Err(Refusal::new(
                    "hide",
                    format!("{} has no existing folder above it", folder.display()),
                ));
            };
            match std::fs::symlink_metadata(parent) {
                Ok(meta) => break (parent, meta),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    missing.push(parent);
                    above = parent;
                }
                Err(error) => return Err(Refusal::io("hide", parent, &error)),
            }
        };
        let (ancestor, meta) = ancestor;
        missing.reverse();
        // Part 4 (P2): a linked folder above (`~/.config -> dotfiles/config`)
        // is judged as part 3 judges it ([`hold_link_target`]), and the
        // missing folders are made in its target, through that descriptor.
        let linked_ancestor = meta.file_type().is_symlink();
        let plain_folder = meta.is_dir() && !linked_ancestor;
        let sticky = plain_folder && meta.mode() & 0o1000 != 0;
        let mut current = if linked_ancestor {
            hold_link_target(ancestor, uid)?
        } else {
            if !(sticky && missing.len() == 1) {
                if plain_folder && meta.uid() == 0 && meta.uid() != uid && meta.mode() & 0o022 == 0
                {
                    return Ok(None);
                }
                judge_folder(ancestor, uid)?;
            }
            open_folder(ancestor).map_err(|e| Refusal::io("hide", ancestor, &e))?
        };
        for path in missing {
            let name = path
                .file_name()
                .ok_or_else(|| Refusal::new("hide", format!("{} has no name", path.display())))?;
            let name = cstring(name).map_err(|e| Refusal::io("hide", path, &e))?;
            current = make_one(&current, &name, uid)
                .map_err(|why| Refusal::new("hide", format!("{}: {why}", path.display())))?;
        }
        Ok(Some(folder.to_path_buf()))
    }

    /// Make `name` (0700) in the held folder, open it without following a
    /// link, and read it back by descriptor. A folder another process made
    /// first is taken as it is, when it is still a plain folder.
    fn make_one(folder: &OwnedFd, name: &CString, uid: u32) -> Result<OwnedFd, String> {
        // SAFETY: mkdirat reads the NUL-terminated name relative to a live
        // descriptor and touches no other memory.
        let made = unsafe { libc::mkdirat(folder.as_raw_fd(), name.as_ptr(), 0o700) } == 0;
        let error = io::Error::last_os_error();
        if !made && error.raw_os_error() != Some(libc::EEXIST) {
            return Err(error.to_string());
        }
        let fd = open_at(folder.as_raw_fd(), name, libc::O_DIRECTORY).map_err(|e| e.to_string())?;
        let stat = fstat(&fd).map_err(|e| e.to_string())?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err("is not a folder".to_owned());
        }
        if made && (stat.st_uid != uid || stat.st_mode & 0o7777 != 0o700) {
            return Err(format!(
                "was made but reads back as uid {} mode {:o}, not the person's own with mode 700",
                stat.st_uid,
                stat.st_mode & 0o7777
            ));
        }
        Ok(fd)
    }

    /// One resolved path held open with `O_PATH` (P1): the object a mount
    /// lands on, the folder that holds it and its name there (to reach the
    /// mount made on it, [`reopen`]), and its depth below `/`.
    pub(super) struct Held {
        path: PathBuf,
        fd: OwnedFd,
        parent: OwnedFd,
        name: CString,
        depth: usize,
    }

    /// An entry `--hide-except` keeps: a folder, held, or a link, read.
    enum Kept {
        Folder(CString, OwnedFd),
        Link(CString, CString),
    }

    /// One mount the namespace's first process makes, on a held object.
    enum Op {
        Pin(Held),
        /// Part 4: a link entry bound onto itself (the link inode, held
        /// with `O_PATH | O_NOFOLLOW`).
        LinkPin(Held),
        Hide(Held),
        HideFile(Held),
        HideExcept(Held, Vec<Kept>),
        ReadOnly(Held),
        /// Part 4: a per-session folder bound read-write onto a system
        /// folder (`/tmp`, `/var/tmp`, `/dev/shm`).
        Private {
            from: Held,
            onto: Held,
            step: &'static str,
        },
        /// Part 4: the runtime folder, covered with an empty tmpfs the
        /// person owns.
        Runtime(Held),
        /// Part 4: a socket bound back in at its own path.
        BindIn(Held),
    }

    impl Op {
        fn held(&self) -> &Held {
            match self {
                Op::Pin(held)
                | Op::LinkPin(held)
                | Op::Hide(held)
                | Op::HideFile(held)
                | Op::HideExcept(held, _)
                | Op::ReadOnly(held)
                | Op::Runtime(held)
                | Op::BindIn(held)
                | Op::Private { onto: held, .. } => held,
            }
        }

        /// What the mount is, where it lands, and what it binds from where
        /// that is another object (tests only).
        #[cfg(test)]
        fn describe(&self) -> (&'static str, PathBuf, Option<PathBuf>) {
            let kind = match self {
                Op::Pin(_) => "pin",
                Op::LinkPin(_) => "link_pin",
                Op::Hide(_) => "hide",
                Op::HideFile(_) => "hide_file",
                Op::HideExcept(..) => "hide_except",
                Op::ReadOnly(_) => "read_only",
                Op::Runtime(_) => "runtime",
                Op::BindIn(_) => "bind_in",
                Op::Private { step, from, onto } => {
                    return (*step, onto.path.clone(), Some(from.path.clone()));
                }
            };
            (kind, self.held().path.clone(), None)
        }
    }

    /// The mounts the namespace's first process would make for `plan`, as
    /// [`Op::describe`] names them: the outer process's preparation and
    /// every hold, which need no namespace (tests only).
    /// One mount as [`Op::describe`] names it: its kind, its target and its
    /// source (tests only).
    #[cfg(test)]
    pub(super) type Mount = (&'static str, PathBuf, Option<PathBuf>);

    #[cfg(test)]
    pub(super) fn mounts_for(plan: &Plan) -> Result<Vec<Mount>, Refusal> {
        let resolved = prepare(plan)?;
        let ops = hold_all(&resolved)?;
        Ok(ops.iter().map(Op::describe).collect())
    }

    /// `/proc/self/fd/N`: mount(2) resolves this magic link to the very
    /// object the descriptor holds, so no name is looked up again.
    fn fd_path(fd: &OwnedFd) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
    }

    /// Hold every resolved path, deepest first. Every mount lands on its held
    /// (mount, dentry) pair, which is only the one a path reaches while no
    /// mount of ours covers a folder above it. So the deeper mounts are made
    /// first, and each later bind of a folder above them (a pin, a read-only
    /// path) is recursive (`MS_REC`), which copies them into the new view.
    /// Part 4's link pins are sorted with them; the private system folders,
    /// the runtime cover and the sockets bound back in follow, last.
    fn hold_all(resolved: &Resolved) -> Result<Vec<Op>, Refusal> {
        let mut ops = Vec::new();
        for path in &resolved.pin {
            ops.push(Op::Pin(
                hold(path).map_err(|e| Refusal::io("pin", path, &e))?,
            ));
        }
        for path in &resolved.hide {
            ops.push(Op::Hide(
                hold(path).map_err(|e| Refusal::io("hide", path, &e))?,
            ));
        }
        for path in &resolved.hide_files {
            let held = hold(path).map_err(|e| Refusal::io("hide_file", path, &e))?;
            ops.push(Op::HideFile(held));
        }
        for (path, names) in &resolved.hide_except {
            let held = hold(path).map_err(|e| Refusal::io("hide_except", path, &e))?;
            let kept = hold_kept(&held, names)?;
            ops.push(Op::HideExcept(held, kept));
        }
        for path in &resolved.read_only {
            let held = hold(path).map_err(|e| Refusal::io("read_only", path, &e))?;
            // Part 3: a start entry made before the namespace is bound only
            // while the held object is the very one made.
            if let Some((_, id)) = resolved.made.iter().find(|(at, _)| at == path) {
                let stat = fstat(&held.fd).map_err(|e| Refusal::io("read_only", path, &e))?;
                if (stat.st_dev, stat.st_ino) != *id {
                    return Err(Refusal::new(
                        "read_only",
                        format!(
                            "{} was made before the namespace, but its path now leads to another object",
                            path.display()
                        ),
                    ));
                }
            }
            ops.push(Op::ReadOnly(held));
        }
        // Part 4: each link on the way, its entry held as the link itself.
        // A link pin lands on its entry's own dentry, one below its folder,
        // so the depth order below makes it before any pin or read-only bind
        // of a folder above it (whose recursive bind copies it), and its
        // place among the covers on the link's target does not matter: they
        // land on other dentries, and a bind of the link inode onto itself
        // does not change where the link points, so every mount made through
        // the target's path stays in reach through the link.
        for link in &resolved.links {
            let held = hold_link(link).map_err(|e| link_refusal(link, &e))?;
            ops.push(Op::LinkPin(held));
        }
        // Stable: at one depth the plan's order stays.
        ops.sort_by_key(|op| std::cmp::Reverse(op.held().depth));
        // Part 4: the private system folders, the runtime cover, then the
        // sockets bound back in, after every other mount. A cover made
        // earlier under `/tmp` (`/tmp/tmux-<uid>`) then lies beneath the
        // private `/tmp`, out of reach and harmless; no later recursive bind
        // above them exists to copy or miss them; and a socket bound back in
        // lands inside the private folder or cover its path now leads to.
        for private in &resolved.private {
            let refused = |e: &io::Error| Refusal::io(private.step, &private.at, e);
            let from = hold(&private.at).map_err(|e| refused(&e))?;
            let stat = fstat(&from.fd).map_err(|e| refused(&e))?;
            if (stat.st_dev, stat.st_ino) != private.id {
                return Err(Refusal::new(
                    private.step,
                    format!(
                        "{} was judged before the namespace, but its path now leads to another object",
                        private.at.display()
                    ),
                ));
            }
            let onto =
                hold(&private.onto).map_err(|e| Refusal::io(private.step, &private.onto, &e))?;
            ops.push(Op::Private {
                from,
                onto,
                step: private.step,
            });
        }
        if let Some(dir) = &resolved.runtime {
            let held = hold(dir).map_err(|e| Refusal::io("runtime", dir, &e))?;
            ops.push(Op::Runtime(held));
        }
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        for path in &resolved.bind_in {
            let held = hold(path).map_err(|e| Refusal::io("folder", path, &e))?;
            let stat = fstat(&held.fd).map_err(|e| Refusal::io("folder", path, &e))?;
            if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || stat.st_uid != uid {
                return Err(Refusal::new(
                    "folder",
                    format!(
                        "{} is bound in, but it is not a socket of the person's own",
                        path.display()
                    ),
                ));
            }
            ops.push(Op::BindIn(held));
        }
        Ok(ops)
    }

    /// Part 4: the entry of the link at `link` (its folder resolved, then
    /// its name), held as the link itself: its folder held from `/` without
    /// following any link ([`hold`]), then `openat(folder, name, O_PATH |
    /// O_NOFOLLOW | O_CLOEXEC)`, which on a symbolic link holds the link
    /// inode. Refused when the entry is no longer a link.
    fn hold_link(link: &Path) -> io::Result<Held> {
        let (Some(folder), Some(name)) = (link.parent(), link.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "it has no folder above it",
            ));
        };
        let folder = hold(folder)?;
        let name = cstring(name)?;
        let fd = open_at(folder.fd.as_raw_fd(), &name, 0)?;
        if fstat(&fd)?.st_mode & libc::S_IFMT != libc::S_IFLNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "it is no longer a symbolic link",
            ));
        }
        Ok(Held {
            path: link.to_path_buf(),
            fd,
            parent: folder.fd,
            name,
            depth: folder.depth + 1,
        })
    }

    /// Open a canonical path from `/`, one component at a time, with
    /// `O_PATH | O_NOFOLLOW`. A link found on the way is a swap made after
    /// the path was resolved: refused.
    pub(super) fn hold(path: &Path) -> io::Result<Held> {
        let not_canonical =
            || io::Error::new(io::ErrorKind::InvalidInput, "the path is not canonical");
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(not_canonical());
        }
        let mut current = open_at(libc::AT_FDCWD, c"/", libc::O_DIRECTORY)?;
        let mut above = None;
        let mut depth = 0;
        for component in components {
            let Component::Normal(part) = component else {
                return Err(not_canonical());
            };
            let name = cstring(part)?;
            let next = open_at(current.as_raw_fd(), &name, 0)?;
            if fstat(&next)?.st_mode & libc::S_IFMT == libc::S_IFLNK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} is a symbolic link that appeared after the path was resolved",
                        part.to_string_lossy()
                    ),
                ));
            }
            above = Some((std::mem::replace(&mut current, next), name));
            depth += 1;
        }
        let Some((parent, name)) = above else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the root itself",
            ));
        };
        Ok(Held {
            path: path.to_path_buf(),
            fd: current,
            parent,
            name,
            depth,
        })
    }

    /// The entries `--hide-except` keeps, held before the cover hides them.
    fn hold_kept(folder: &Held, names: &[String]) -> Result<Vec<Kept>, Refusal> {
        let mut kept = Vec::new();
        for name in names {
            let path = folder.path.join(name);
            let refused = |e: &io::Error| Refusal::io("hide_except", &path, e);
            let cname = cstring(OsStr::new(name)).map_err(|e| refused(&e))?;
            let fd = match open_at(folder.fd.as_raw_fd(), &cname, 0) {
                Ok(fd) => fd,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(refused(&error)),
            };
            let kind = fstat(&fd).map_err(|e| refused(&e))?.st_mode & libc::S_IFMT;
            if kind == libc::S_IFLNK {
                let target = read_link(&fd).map_err(|e| refused(&e))?;
                kept.push(Kept::Link(cname, target));
            } else if kind == libc::S_IFDIR {
                // Once covered, the kept folder is reached by its own
                // descriptor, never by name.
                kept.push(Kept::Folder(cname, fd));
            } else {
                return Err(Refusal::new(
                    "hide_except",
                    format!("{} is neither a folder nor a link", path.display()),
                ));
            }
        }
        Ok(kept)
    }

    /// `openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC | extra)`. Close
    /// on exec: the shell never inherits a descriptor of a covered object.
    fn open_at(dirfd: libc::c_int, name: &CStr, extra: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: openat reads the NUL-terminated name and returns a new
        // descriptor or -1; O_PATH opens take no mode argument.
        let fd = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | extra,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat succeeded and returned a fresh descriptor with no owner.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// A folder by its path (as P3 names it), not a link.
    fn open_folder(path: &Path) -> io::Result<OwnedFd> {
        let path = cstring(path.as_os_str())?;
        open_at(libc::AT_FDCWD, &path, libc::O_DIRECTORY)
    }

    fn fstat(fd: &impl AsRawFd) -> io::Result<libc::stat> {
        // SAFETY: fstat writes into a zeroed, correctly sized buffer.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is live and the buffer is the kernel's stat.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat)
    }

    /// The target of the link `fd` holds (`O_PATH | O_NOFOLLOW`).
    fn read_link(fd: &OwnedFd) -> io::Result<CString> {
        let mut buffer = vec![0_u8; libc::PATH_MAX as usize + 1];
        // SAFETY: readlinkat with an empty name reads the link the O_PATH
        // descriptor holds into the buffer, at most its length.
        let read = unsafe {
            libc::readlinkat(
                fd.as_raw_fd(),
                c"".as_ptr(),
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
            )
        };
        let Ok(read) = usize::try_from(read) else {
            return Err(io::Error::last_os_error());
        };
        if read >= buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the link is too long",
            ));
        }
        buffer.truncate(read);
        CString::new(buffer)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "NUL in a link"))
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

    /// The step a start file or folder refuses under.
    const START: &str = "start_file";

    /// Member 2a, part 2: make each absent start folder and file the plan
    /// names, then complete bash's login chain, as the person, before any
    /// namespace. What exists is never touched. The read-only binds come
    /// from the plan's `read_only`, which names every path made here
    /// ([`Plan::parse`] refuses a plan that does not). Answers each entry
    /// made, read by its own descriptor (part 3).
    pub(super) fn make_start_entries(plan: &Plan, uid: u32) -> Result<Vec<Made>, Refusal> {
        let mut made = Vec::new();
        for folder in &plan.make_folders {
            made.extend(make_start_folder_at(folder, uid)?);
        }
        for file in &plan.make_files {
            made.extend(make_start_file_at(file, uid, || Ok(Vec::new()))?);
        }
        if let Some(home) = &plan.login_chain {
            made.extend(complete_login_chain_at(home, uid)?.into_iter().flatten());
        }
        Ok(made)
    }

    /// A start file or folder this run made: the path the plan names, where
    /// its own descriptor says it is (`/proc/self/fd/N`, read while the
    /// descriptor is open: under a linked folder, inside the link's target),
    /// and its (device, inode).
    pub(super) struct Made {
        pub(super) path: PathBuf,
        pub(super) at: PathBuf,
        id: Id,
    }

    /// Read the entry `path` names, just made and still open as `fd`.
    fn made_entry(path: &Path, fd: &impl AsRawFd) -> Result<Made, Refusal> {
        let refused = |error: &io::Error| Refusal::io(START, path, error);
        let stat = fstat(fd).map_err(|e| refused(&e))?;
        let at = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .map_err(|e| refused(&e))?;
        Ok(Made {
            path: path.to_path_buf(),
            at,
            id: (stat.st_dev, stat.st_ino),
        })
    }

    /// bash's login chain, completed in the ruling's order, so a login bash
    /// reads exactly what it read before:
    ///
    /// 1. `~/.bash_login` is never made, and `~/.bash_profile` never empty
    ///    (an empty one would hide `~/.bash_login` and `~/.profile`);
    /// 2. `~/.profile`, where absent, is made empty first;
    /// 3. then `~/.bash_profile`, where absent, is made as one static line
    ///    computed from the layout at that moment: [`BASH_LOGIN_SHIM`] where
    ///    `~/.bash_login` exists, else [`PROFILE_SHIM`]. Static, so a
    ///    `~/.bash_login` made later (from inside a contained command, say)
    ///    is never read. An existing `~/.bash_profile` is never touched.
    ///
    /// The binds (each of the three that exists, read-only) come from the
    /// plan. Answers `~/.profile` and `~/.bash_profile`, each where it was
    /// made.
    fn complete_login_chain_at(home: &Path, uid: u32) -> Result<[Option<Made>; 2], Refusal> {
        let [bash_profile, bash_login, profile] = LOGIN_CHAIN.map(|name| home.join(name));
        let profile_made = make_start_file_at(&profile, uid, || Ok(Vec::new()))?;
        let bash_profile_made = make_start_file_at(&bash_profile, uid, || {
            bash_profile_shim(&bash_login, &profile)
        })?;
        Ok([profile_made, bash_profile_made])
    }

    /// [`complete_login_chain_at`], answering whether each of `~/.profile`
    /// and `~/.bash_profile` was made.
    #[cfg(test)]
    pub(super) fn complete_login_chain(home: &Path, uid: u32) -> Result<(bool, bool), Refusal> {
        let [profile, bash_profile] = complete_login_chain_at(home, uid)?;
        Ok((profile.is_some(), bash_profile.is_some()))
    }

    /// The one line of a made `~/.bash_profile`: bash's own choice between
    /// `~/.bash_login` and `~/.profile`, read now and written down. Where
    /// neither exists (`~/.profile` is a dangling link, or was not made
    /// first) it refuses: an empty `~/.bash_profile` is never made.
    fn bash_profile_shim(bash_login: &Path, profile: &Path) -> Result<Vec<u8>, Refusal> {
        if bash_reads(bash_login) {
            return Ok(BASH_LOGIN_SHIM.as_bytes().to_vec());
        }
        if bash_reads(profile) {
            return Ok(PROFILE_SHIM.as_bytes().to_vec());
        }
        Err(Refusal::new(
            START,
            format!(
                "~/.bash_profile cannot be made: neither {} nor {} exists, and an empty one would hide what a login bash reads",
                bash_login.display(),
                profile.display()
            ),
        ))
    }

    /// Whether a login bash takes `path` as there: its open of the file would
    /// fail with nothing, or with anything but "no such file" (bash's
    /// `_evalfile` goes on to the next file only on `ENOENT`, so a dangling
    /// link is absent to it).
    fn bash_reads(path: &Path) -> bool {
        !matches!(std::fs::metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
    }

    /// Whether nothing at all is at `path` (a dangling link is something).
    fn absent(path: &Path) -> Result<bool, Refusal> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(Refusal::io(START, path, &error)),
        }
    }

    /// Make the absent folder `path` (mode 0700) in its held folder and read
    /// it back by descriptor. Answers the folder where it was made.
    fn make_start_folder_at(path: &Path, uid: u32) -> Result<Option<Made>, Refusal> {
        if !absent(path)? {
            return Ok(None);
        }
        let (folder, name) = held_parent(path, uid)?;
        let fd = make_one(&folder, &name, uid)
            .map_err(|why| Refusal::new(START, format!("{}: {why}", path.display())))?;
        made_entry(path, &fd).map(Some)
    }

    /// [`make_start_folder_at`], answering whether the folder was made.
    #[cfg(test)]
    pub(super) fn make_start_folder(path: &Path, uid: u32) -> Result<bool, Refusal> {
        make_start_folder_at(path, uid).map(|made| made.is_some())
    }

    /// [`make_start_file_at`], answering whether the file was made.
    #[cfg(test)]
    pub(super) fn make_start_file(
        path: &Path,
        uid: u32,
        content: impl FnOnce() -> Result<Vec<u8>, Refusal>,
    ) -> Result<bool, Refusal> {
        make_start_file_at(path, uid, content).map(|made| made.is_some())
    }

    /// Make the absent file `path` with what `content` answers, mode 0600
    /// exactly, in its held folder, never through a link (`O_CREAT |
    /// O_EXCL`), and read it back by descriptor: a plain file, the person's
    /// own, mode 0600, every byte written. `content` is asked only once the
    /// file is found absent. A file another process made first is taken as
    /// it is. Answers the file where it was made.
    fn make_start_file_at(
        path: &Path,
        uid: u32,
        content: impl FnOnce() -> Result<Vec<u8>, Refusal>,
    ) -> Result<Option<Made>, Refusal> {
        if !absent(path)? {
            return Ok(None);
        }
        let (folder, name) = held_parent(path, uid)?;
        let content = content()?;
        let refused = |error: &io::Error| Refusal::io(START, path, error);
        let mode: libc::mode_t = 0o600;
        // SAFETY: openat reads the NUL-terminated name relative to a live
        // descriptor and returns a new descriptor or -1; with O_CREAT it reads
        // the one variadic mode argument, a mode_t.
        let fd = unsafe {
            libc::openat(
                folder.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EEXIST) {
                return Ok(None);
            }
            return Err(refused(&error));
        }
        // SAFETY: openat succeeded and returned a fresh descriptor with no owner.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: fchmod changes only the mode of the live descriptor's file
        // (the creation mode was narrowed by the umask).
        if unsafe { libc::fchmod(fd.as_raw_fd(), mode) } != 0 {
            return Err(refused(&io::Error::last_os_error()));
        }
        let mut file = File::from(fd);
        file.write_all(&content).map_err(|e| refused(&e))?;
        let meta = file.metadata().map_err(|e| refused(&e))?;
        if !meta.is_file()
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o600
            || meta.len() != content.len() as u64
        {
            return Err(Refusal::new(
                START,
                format!(
                    "{} was made but reads back as uid {} mode {:o} with {} bytes, not the person's own with mode 600 and {} bytes",
                    path.display(),
                    meta.uid(),
                    meta.mode() & 0o7777,
                    meta.len(),
                    content.len()
                ),
            ));
        }
        made_entry(path, &file).map(Some)
    }

    /// The one folder judge (VIBE-3915 member 2a, shared with CAD-3779's
    /// untrusted-home refusal so there is one judge, not two): `folder`, held
    /// by an `O_PATH` descriptor, when it is a folder the calling person owns
    /// that no one else can write and that is not sticky. A folder that is a
    /// symbolic link is accepted only as part 3 rules: the link is the
    /// person's own, its target is judged by `fstat` on the descriptor opened
    /// once through it, and the link keeps its inode across the open. Every
    /// refusal names the folder and why; a caller acts only through the
    /// returned descriptor, never by the path again.
    ///
    /// # Errors
    ///
    /// The refusal, step `folder`.
    pub fn judge_own_folder(folder: &Path) -> Result<OwnedFd, Refusal> {
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        let meta = std::fs::symlink_metadata(folder)
            .map_err(|error| Refusal::io("folder", folder, &error))?;
        if meta.file_type().is_symlink() {
            hold_link_target(folder, uid)
        } else {
            judge_and_hold(folder, uid)
        }
    }

    /// The folder that holds `path`, held, and `path`'s name in it. The
    /// nearest existing folder above must be judged the person's own
    /// ([`judge_folder`]: not a link, theirs, writable by no one else, not
    /// sticky), or, where it is a symbolic link, pass part 3's judge
    /// ([`hold_link_target`]); each missing folder down to `path`'s is made
    /// 0700 and read back ([`make_one`]), through the held descriptor.
    fn held_parent(path: &Path, uid: u32) -> Result<(OwnedFd, CString), Refusal> {
        let no_place = || {
            Refusal::new(
                START,
                format!("{} has no name or no folder above it", path.display()),
            )
        };
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(no_place());
        };
        let name = cstring(name).map_err(|e| Refusal::io(START, path, &e))?;
        let mut missing = Vec::new();
        let mut nearest = parent;
        let found = loop {
            match std::fs::symlink_metadata(nearest) {
                Ok(meta) => break meta,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    missing.push(nearest);
                    nearest = nearest.parent().ok_or_else(no_place)?;
                }
                Err(error) => return Err(Refusal::io(START, nearest, &error)),
            }
        };
        let mut current = if found.file_type().is_symlink() {
            hold_link_target(nearest, uid)?
        } else {
            judge_and_hold(nearest, uid)?
        };
        for folder in missing.into_iter().rev() {
            let part = folder.file_name().ok_or_else(no_place)?;
            let part = cstring(part).map_err(|e| Refusal::io(START, folder, &e))?;
            current = make_one(&current, &part, uid)
                .map_err(|why| Refusal::new(START, format!("{}: {why}", folder.display())))?;
        }
        Ok((current, name))
    }

    /// [`judge_folder`], then the folder held without following a link and
    /// judged again by its descriptor, so what is held is what was judged.
    fn judge_and_hold(folder: &Path, uid: u32) -> Result<OwnedFd, Refusal> {
        judge_folder(folder, uid)?;
        let held = open_folder(folder).map_err(|e| Refusal::io("folder", folder, &e))?;
        let stat = fstat(&held).map_err(|e| Refusal::io("folder", folder, &e))?;
        if stat.st_uid != uid || stat.st_mode & 0o1022 != 0 {
            return Err(Refusal::new(
                "folder",
                format!("{} changed while it was judged", folder.display()),
            ));
        }
        Ok(held)
    }

    /// Part 3: the nearest existing folder above a start entry is a symbolic
    /// link (a dotfile manager's `~/.config -> dotfiles/config`). Accepted,
    /// and its target held, only when:
    ///
    /// 1. the link itself, read in the held folder that holds it without
    ///    following it (`fstatat(…, AT_SYMLINK_NOFOLLOW)`), is a link and the
    ///    person's own;
    /// 2. its target, opened once through the held folder and the link's
    ///    name with `O_PATH | O_DIRECTORY` and without `O_NOFOLLOW`
    ///    ([`open_link_target`]), exists (a dangling link is refused, and
    ///    the target is never made), and, judged by `fstat` on that very
    ///    descriptor, is a folder, the person's own, not writable by group
    ///    or others, and not sticky;
    /// 3. the link, read again the same way after the open, is still a link,
    ///    the person's own, with the same (device, inode) as at step 1: a
    ///    link swapped between the judge and the open is refused.
    ///
    /// Every entry below is then made through the descriptor answered here
    /// (`mkdirat` and `openat` with `O_NOFOLLOW` on each name), never by path
    /// again.
    ///
    /// A link whose target is itself a link: the open follows the whole
    /// chain (the kernel resolves it, as for any path), and the folder it
    /// ends in is accepted as long as that descriptor passes step 2. The
    /// links in between are not judged one by one: what is made lands in
    /// the folder the descriptor holds, and that folder is what is judged.
    ///
    /// The folder that holds the link is the anchor of the reads and the
    /// open, held by its path as [`open_folder`] holds any (`O_NOFOLLOW` on
    /// its last name only); it is not judged itself, as the folder above a
    /// plain nearest folder is not.
    fn hold_link_target(link: &Path, uid: u32) -> Result<OwnedFd, Refusal> {
        let refused = |why: &str| Refusal::new("folder", format!("{} {why}", link.display()));
        let failed = |error: &io::Error| Refusal::io("folder", link, error);
        let (Some(above), Some(name)) = (link.parent(), link.file_name()) else {
            return Err(refused("has no folder above it"));
        };
        let name = cstring(name).map_err(|e| failed(&e))?;
        let above = open_folder(above).map_err(|e| Refusal::io("folder", above, &e))?;
        let before = lstat_at(&above, &name).map_err(|e| failed(&e))?;
        if before.st_mode & libc::S_IFMT != libc::S_IFLNK {
            return Err(refused("changed while it was judged"));
        }
        if link_owner(&before) != uid {
            return Err(refused("is a symbolic link that is not the person's own"));
        }
        #[cfg(test)]
        between_judge_and_open();
        let target = match open_link_target(&above, &name) {
            Ok(target) => target,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                return Err(refused("is a symbolic link whose target does not exist"));
            }
            Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => {
                return Err(refused(
                    "is a symbolic link to something that is not a folder",
                ));
            }
            Err(error) => return Err(failed(&error)),
        };
        let folder = fstat(&target).map_err(|e| failed(&e))?;
        if folder.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(refused(
                "is a symbolic link to something that is not a folder",
            ));
        }
        if folder.st_uid != uid {
            return Err(refused(
                "is a symbolic link to a folder that is not the person's own",
            ));
        }
        if folder.st_mode & 0o022 != 0 {
            return Err(refused(
                "is a symbolic link to a folder that can be written by others",
            ));
        }
        if folder.st_mode & 0o1000 != 0 {
            return Err(refused("is a symbolic link to a folder that is sticky"));
        }
        let after = lstat_at(&above, &name).map_err(|e| failed(&e))?;
        if after.st_mode & libc::S_IFMT != libc::S_IFLNK || link_owner(&after) != uid {
            return Err(refused("changed while it was judged"));
        }
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) {
            return Err(refused("changed while it was judged"));
        }
        Ok(target)
    }

    /// The owner of a link [`hold_link_target`] read: its `st_uid`.
    #[cfg(not(test))]
    fn link_owner(stat: &libc::stat) -> u32 {
        stat.st_uid
    }

    /// The owner of a link [`hold_link_target`] read: its `st_uid`, or the
    /// owner a test set on this thread ([`set_link_owner`]), since a test
    /// cannot give a link to another person.
    #[cfg(test)]
    fn link_owner(stat: &libc::stat) -> u32 {
        LINK_OWNER.with(std::cell::Cell::get).unwrap_or(stat.st_uid)
    }

    #[cfg(test)]
    thread_local! {
        /// Part 4's test seam for the link-owner check: the owner every link
        /// read on this thread reports, where set.
        static LINK_OWNER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    }

    /// Make every link read on this thread report `owner` (tests only).
    #[cfg(test)]
    pub(super) fn set_link_owner(owner: Option<u32>) {
        LINK_OWNER.with(|cell| cell.set(owner));
    }

    /// `fstatat(folder, name, AT_SYMLINK_NOFOLLOW)`: the entry itself, a link
    /// read as the link.
    fn lstat_at(folder: &OwnedFd, name: &CStr) -> io::Result<libc::stat> {
        // SAFETY: fstatat writes into a zeroed, correctly sized buffer.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is live, the name is NUL-terminated and
        // outlives the call, and the buffer is the kernel's stat.
        let answer = unsafe {
            libc::fstatat(
                folder.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if answer != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat)
    }

    /// The folder the link `name` in `folder` names, opened once:
    /// `openat(folder, name, O_PATH | O_DIRECTORY | O_CLOEXEC)`, without
    /// `O_NOFOLLOW`, so the link is followed. A dangling link answers
    /// `ENOENT`, a link to anything but a folder `ENOTDIR`.
    fn open_link_target(folder: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
        // SAFETY: openat reads the NUL-terminated name relative to a live
        // descriptor and returns a new descriptor or -1; O_PATH opens take no
        // mode argument.
        let fd = unsafe {
            libc::openat(
                folder.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat succeeded and returned a fresh descriptor with no owner.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    #[cfg(test)]
    thread_local! {
        /// Part 3's test seam: a hook run once, on the calling thread,
        /// between [`hold_link_target`]'s first read of the link and its open
        /// of the target, so a test can swap the link at the very point a
        /// race would.
        static BETWEEN_JUDGE_AND_OPEN: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::Cell::new(None) };
    }

    /// Run `hook` at the next point between the judge and the open on this
    /// thread (tests only).
    #[cfg(test)]
    pub(super) fn set_between_judge_and_open(hook: impl FnOnce() + 'static) {
        BETWEEN_JUDGE_AND_OPEN.with(|cell| cell.set(Some(Box::new(hook))));
    }

    #[cfg(test)]
    fn between_judge_and_open() {
        if let Some(hook) = BETWEEN_JUDGE_AND_OPEN.with(std::cell::Cell::take) {
            hook();
        }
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
    fn init(ops: Vec<Op>, program: &[OsString], mut status: File, mut relay: File) -> ! {
        // `contain` takes the held descriptors and closes every one before it
        // returns; they close on exec besides, so the shell holds none.
        if let Err(refusal) = contain(ops) {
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

    /// Every mount, the nested-namespace limits, `no_new_privs`, Landlock's
    /// scope and the seccomp filter, in that order. Takes the held
    /// descriptors and closes each once its mount is made.
    fn contain(ops: Vec<Op>) -> Result<(), Refusal> {
        let root = Path::new("/");
        mount(None, root, None, libc::MS_REC | libc::MS_PRIVATE, None)
            .map_err(|e| Refusal::io("private", root, &e))?;
        // Every mount below names its target as `/proc/self/fd/N`, which
        // this fresh `/proc` (this pid namespace's) resolves.
        let proc = Path::new("/proc");
        mount(
            Some(OsStr::new("proc")),
            proc,
            Some("proc"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        )
        .map_err(|e| Refusal::io("proc", proc, &e))?;
        for op in ops {
            match op {
                Op::Pin(held) => {
                    bind_self(&held).map_err(|e| Refusal::io("pin", &held.path, &e))?;
                }
                Op::Hide(held) => mount(
                    Some(OsStr::new("tmpfs")),
                    &fd_path(&held.fd),
                    Some("tmpfs"),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
                    Some("mode=0500,size=4k"),
                )
                .map_err(|e| Refusal::io("hide", &held.path, &e))?,
                Op::HideFile(held) => mount(
                    Some(OsStr::new("/dev/null")),
                    &fd_path(&held.fd),
                    None,
                    libc::MS_BIND,
                    None,
                )
                .map_err(|e| Refusal::io("hide_file", &held.path, &e))?,
                Op::ReadOnly(held) => {
                    let refused = |e: &io::Error| Refusal::io("read_only", &held.path, e);
                    bind_self(&held).map_err(|e| refused(&e))?;
                    let top = reopen(&held).map_err(|e| refused(&e))?;
                    make_read_only(&top).map_err(|e| refused(&e))?;
                }
                Op::HideExcept(held, kept) => {
                    hide_except(&held, kept)
                        .map_err(|e| Refusal::io("hide_except", &held.path, &e))?;
                }
                Op::LinkPin(held) => link_pin_outcome(&held.path, bind_link(&held))?,
                Op::Private { from, onto, step } => {
                    bind_private(&from, &onto).map_err(|e| Refusal::io(step, &onto.path, &e))?;
                }
                Op::Runtime(held) => {
                    private_runtime(&held).map_err(|e| Refusal::io("runtime", &held.path, &e))?;
                }
                Op::BindIn(held) => {
                    bind_in(&held).map_err(|e| Refusal::io("bind_in", &held.path, &e))?;
                }
            }
        }
        deny_nested_namespaces()?;
        no_new_privs()?;
        scope_abstract_sockets()?;
        install_filter()
    }

    /// Bind a held folder onto itself, recursively: the mounts already made
    /// below it (deeper first, see [`hold_all`]) are copied into the new
    /// view, with their flags.
    fn bind_self(held: &Held) -> io::Result<()> {
        let path = fd_path(&held.fd);
        mount(
            Some(path.as_os_str()),
            &path,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )
    }

    /// Part 4: bind the held link inode onto itself (`MS_BIND`, both ends
    /// the link: a non-folder onto a non-folder), so its entry is a mount
    /// point that cannot be removed, renamed or replaced from inside
    /// (`EBUSY`), then read the entry again by name: the same inode on a
    /// new mount ([`reopen`]). Whether a kernel takes a bind onto a symbolic
    /// link through `/proc/self/fd/N` is measured only on
    /// `rust-node-userns`; any error refuses the boundary
    /// ([`link_pin_outcome`]).
    fn bind_link(held: &Held) -> io::Result<()> {
        let path = fd_path(&held.fd);
        mount(Some(path.as_os_str()), &path, None, libc::MS_BIND, None)?;
        reopen(held)?;
        Ok(())
    }

    /// Part 4: bind the held per-session folder `from` read-write onto the
    /// held system folder `onto` (`MS_BIND`, not recursive: nothing below
    /// either is carried in), then check that `onto`'s name, looked up in
    /// its held folder, now leads to `from`'s inode on a new mount.
    fn bind_private(from: &Held, onto: &Held) -> io::Result<()> {
        let source = fd_path(&from.fd);
        mount(
            Some(source.as_os_str()),
            &fd_path(&onto.fd),
            None,
            libc::MS_BIND,
            None,
        )?;
        let top = open_at(onto.parent.as_raw_fd(), &onto.name, libc::O_DIRECTORY)?;
        let (a, b) = (fstat(&from.fd)?, fstat(&top)?);
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) || mount_id(&from.fd)? == mount_id(&top)? {
            return Err(io::Error::other(
                "the private folder is not where the name leads",
            ));
        }
        Ok(())
    }

    /// Part 4: cover the held runtime folder with an empty tmpfs, mode
    /// 0700, owned by the person (a tmpfs's root takes its mounter's
    /// filesystem uid), then check that the name leads to it.
    fn private_runtime(held: &Held) -> io::Result<()> {
        mount(
            Some(OsStr::new("tmpfs")),
            &fd_path(&held.fd),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some("mode=0700,size=8m"),
        )?;
        let top = open_at(held.parent.as_raw_fd(), &held.name, libc::O_DIRECTORY)?;
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        if mount_id(&top)? == mount_id(&held.fd)? || !is_tmpfs(&top)? || fstat(&top)?.st_uid != uid
        {
            return Err(io::Error::other(
                "the private runtime folder is not where its name leads, or not the person's own",
            ));
        }
        Ok(())
    }

    /// Part 4: bind the held socket back in at its own path. Its place is
    /// reached from `/` one name at a time without following a link
    /// ([`mount_point_at`]): inside the private folder or cover its path
    /// now leads to, a missing folder is made (0700) and the socket's name
    /// made as an empty file to bind onto. Then the name must lead to the
    /// socket's inode on a new mount.
    fn bind_in(socket: &Held) -> io::Result<()> {
        let (folder, name, point) = mount_point_at(&socket.path)?;
        let source = fd_path(&socket.fd);
        mount(
            Some(source.as_os_str()),
            &fd_path(&point),
            None,
            libc::MS_BIND,
            None,
        )?;
        let top = open_at(folder.as_raw_fd(), &name, 0)?;
        let (a, b) = (fstat(&socket.fd)?, fstat(&top)?);
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) || mount_id(&point)? == mount_id(&top)? {
            return Err(io::Error::other(
                "the socket's bind is not where its name leads",
            ));
        }
        Ok(())
    }

    /// The place to bind onto at the canonical `path`, as it is now: each
    /// folder opened from `/` with `O_PATH | O_NOFOLLOW | O_DIRECTORY` (a
    /// link is refused), a missing one made 0700; the last name opened the
    /// same way without `O_DIRECTORY`, made as an empty file (mode 0600,
    /// `O_CREAT | O_EXCL | O_NOFOLLOW`) where missing, and refused when it
    /// is a link or a folder. Answers the folder, the name and the place.
    fn mount_point_at(path: &Path) -> io::Result<(OwnedFd, CString, OwnedFd)> {
        let not_canonical =
            || io::Error::new(io::ErrorKind::InvalidInput, "the path is not canonical");
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(not_canonical());
        }
        let names = components
            .map(|component| match component {
                Component::Normal(part) => cstring(part),
                _ => Err(not_canonical()),
            })
            .collect::<io::Result<Vec<CString>>>()?;
        let Some((last, folders)) = names.split_last() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the root itself",
            ));
        };
        let mut current = open_at(libc::AT_FDCWD, c"/", libc::O_DIRECTORY)?;
        for name in folders {
            current = match open_at(current.as_raw_fd(), name, libc::O_DIRECTORY) {
                Ok(next) => next,
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                    // SAFETY: mkdirat reads the NUL-terminated name relative
                    // to a live descriptor and touches no other memory.
                    let made = unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) };
                    if made != 0 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() != Some(libc::EEXIST) {
                            return Err(error);
                        }
                    }
                    open_at(current.as_raw_fd(), name, libc::O_DIRECTORY)?
                }
                Err(error) => return Err(error),
            };
        }
        let point = match open_at(current.as_raw_fd(), last, 0) {
            Ok(point) => point,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                let mode: libc::mode_t = 0o600;
                // SAFETY: openat reads the NUL-terminated name relative to a
                // live descriptor and returns a new descriptor or -1; with
                // O_CREAT it reads the one variadic mode argument, a mode_t.
                let fd = unsafe {
                    libc::openat(
                        current.as_raw_fd(),
                        last.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        mode,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: openat succeeded and returned a fresh descriptor
                // with no owner; it is closed at once.
                drop(unsafe { OwnedFd::from_raw_fd(fd) });
                open_at(current.as_raw_fd(), last, 0)?
            }
            Err(error) => return Err(error),
        };
        let kind = fstat(&point)?.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK || kind == libc::S_IFDIR {
            return Err(io::Error::other("the socket's place is a link or a folder"));
        }
        Ok((current, last.clone(), point))
    }

    /// The mount just made on `held`. mount(2) puts a new mount on top of
    /// the held (mount, dentry) pair, but the held descriptor still names
    /// the pair beneath it, and `/proc/self/fd/N` resolves to that pair
    /// again. A name lookup of the entry in its held folder crosses into the
    /// topmost mount, so the mount is reached as `openat(parent, name)`;
    /// it must be the same inode on another mount, else something moved the
    /// name meanwhile and the boundary refuses.
    fn reopen(held: &Held) -> io::Result<OwnedFd> {
        let top = open_at(held.parent.as_raw_fd(), &held.name, 0)?;
        same_object_on_a_new_mount(&held.fd, &top)?;
        Ok(top)
    }

    fn same_object_on_a_new_mount(below: &OwnedFd, top: &OwnedFd) -> io::Result<()> {
        let (a, b) = (fstat(below)?, fstat(top)?);
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
            return Err(io::Error::other(
                "the name led elsewhere after the bind: it was moved",
            ));
        }
        if mount_id(below)? == mount_id(top)? {
            return Err(io::Error::other("the bind is not where its name leads"));
        }
        Ok(())
    }

    /// The mount id of a descriptor (`/proc/self/fdinfo/N`, `mnt_id:`; Linux
    /// 3.15), the id `/proc/self/mountinfo` uses.
    fn mount_id(fd: &OwnedFd) -> io::Result<u64> {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
        info.lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .and_then(|id| id.trim().parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "fdinfo has no mnt_id"))
    }

    /// Whether any mount has the mount `id` as its parent.
    pub(super) fn has_submounts(mountinfo: &str, id: u64) -> bool {
        mountinfo.lines().any(|line| {
            line.split_whitespace()
                .nth(1)
                .and_then(|parent| parent.parse::<u64>().ok())
                == Some(id)
        })
    }

    /// P2: make the mount `top` (a mount's root) and every mount below it
    /// read-only, with `mount_setattr(AT_RECURSIVE)` (Linux 5.12). Where the
    /// kernel has no `mount_setattr`, the remount of the top mount is enough
    /// only when nothing is mounted below it; otherwise refused.
    fn make_read_only(top: &OwnedFd) -> io::Result<()> {
        let attr = libc::mount_attr {
            attr_set: libc::MOUNT_ATTR_RDONLY,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        // SAFETY: attr is an initialized UAPI struct passed with its exact
        // size and the empty name is NUL-terminated; the kernel copies both
        // during the call.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                top.as_raw_fd(),
                c"".as_ptr(),
                (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as libc::c_uint,
                &attr as *const libc::mount_attr,
                std::mem::size_of::<libc::mount_attr>(),
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOSYS) {
            return Err(error);
        }
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")?;
        if has_submounts(&mountinfo, mount_id(top)?) {
            return Err(io::Error::other(
                "mounts lie below it and this kernel has no mount_setattr (Linux 5.12) to make them read-only",
            ));
        }
        remount_read_only(&fd_path(top))
    }

    // include/uapi/linux/magic.h.
    const TMPFS_MAGIC: i64 = 0x0102_1994;

    // `f_type` is `__fsword_t` under glibc and `c_ulong` under musl.
    #[allow(clippy::unnecessary_cast)]
    fn is_tmpfs(fd: &OwnedFd) -> io::Result<bool> {
        // SAFETY: fstatfs writes into a zeroed, correctly sized buffer.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is live (O_PATH allows fstatfs since 3.12).
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat.f_type as i64 == TMPFS_MAGIC)
    }

    /// The allow-list cover: a tmpfs over the folder, each kept folder made
    /// in it and bound back from its held descriptor read-only (P2), each
    /// kept link made again with its target, then the tmpfs read-only.
    fn hide_except(held: &Held, kept: Vec<Kept>) -> io::Result<()> {
        mount(
            Some(OsStr::new("tmpfs")),
            &fd_path(&held.fd),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some("mode=0700,size=64k"),
        )?;
        let root = open_at(held.parent.as_raw_fd(), &held.name, libc::O_DIRECTORY)?;
        if mount_id(&root)? == mount_id(&held.fd)? || !is_tmpfs(&root)? {
            return Err(io::Error::other(
                "the cover is not where the folder's name leads",
            ));
        }
        for entry in kept {
            match entry {
                Kept::Link(name, target) => {
                    // SAFETY: symlinkat reads two NUL-terminated strings
                    // relative to a live descriptor.
                    let rc = unsafe {
                        libc::symlinkat(target.as_ptr(), root.as_raw_fd(), name.as_ptr())
                    };
                    if rc != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Kept::Folder(name, source) => {
                    // SAFETY: mkdirat reads the NUL-terminated name relative
                    // to a live descriptor.
                    if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let point = open_at(root.as_raw_fd(), &name, libc::O_DIRECTORY)?;
                    let from = fd_path(&source);
                    mount(
                        Some(from.as_os_str()),
                        &fd_path(&point),
                        None,
                        libc::MS_BIND | libc::MS_REC,
                        None,
                    )?;
                    // The bind's root is the kept folder's inode on a mount
                    // other than the tmpfs the point was made in.
                    let top = open_at(root.as_raw_fd(), &name, 0)?;
                    let (a, b) = (fstat(&source)?, fstat(&top)?);
                    if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)
                        || mount_id(&point)? == mount_id(&top)?
                    {
                        return Err(io::Error::other("the kept folder's bind is not in place"));
                    }
                    make_read_only(&top)?;
                }
            }
        }
        mount(
            None,
            &fd_path(&root),
            None,
            libc::MS_REMOUNT
                | libc::MS_BIND
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            None,
        )
    }

    /// Nested user namespaces denied, layer (a): this user namespace's own
    /// limits (`/proc/sys/user/*` are per user namespace; the first process
    /// holds `CAP_SYS_RESOURCE` in it) set to 0 and read back.
    fn deny_nested_namespaces() -> Result<(), Refusal> {
        for name in ["max_user_namespaces", "max_mnt_namespaces"] {
            let path = Path::new("/proc/sys/user").join(name);
            let refused = |e: &io::Error| Refusal::io("nested_namespaces", &path, e);
            std::fs::write(&path, "0").map_err(|e| refused(&e))?;
            let read = std::fs::read_to_string(&path).map_err(|e| refused(&e))?;
            if read.trim() != "0" {
                return Err(Refusal::new(
                    "nested_namespaces",
                    format!("{} reads back {:?}, not 0", path.display(), read.trim()),
                ));
            }
        }
        Ok(())
    }

    // Linux UAPI, include/uapi/linux/audit.h (libc names neither).
    #[cfg(target_arch = "x86_64")]
    pub(super) const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    pub(super) const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7;
    // include/uapi/linux/seccomp.h: struct seccomp_data { int nr; __u32 arch;
    // __u64 instruction_pointer; __u64 args[6]; }. A load reads one native
    // 32-bit word, so the low word of args[0] sits at 16 on a little-endian
    // target and at 20 on a big-endian one.
    const DATA_NR: u32 = 0;
    const DATA_ARCH: u32 = 4;
    #[cfg(target_endian = "little")]
    const DATA_ARG0_LOW: u32 = 16;
    #[cfg(target_endian = "big")]
    const DATA_ARG0_LOW: u32 = 20;
    // arch/x86/include/uapi/asm/unistd.h: __X32_SYSCALL_BIT.
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_NO_FLAGS: libc::c_uint = 0;

    /// Nested user namespaces denied, layer (b): a deny-list seccomp filter.
    /// A foreign architecture, or an x32 call on x86_64, kills the process;
    /// `clone3` answers `ENOSYS` (its flags sit in a struct seccomp cannot
    /// read, and libc falls back to `clone`); `unshare` and `clone` with
    /// `CLONE_NEWUSER` in the low word of their first argument (the flags,
    /// on x86_64 and aarch64 both) answer `EPERM`; everything else runs.
    pub(super) fn nested_namespace_filter() -> Result<Vec<libc::sock_filter>, Refusal> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Err(Refusal::new(
                "nested_namespaces",
                "no seccomp filter for this architecture",
            ))
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let instruction = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
                code: code as u16,
                jt,
                jf,
                k,
            };
            let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
            let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
            let set = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
            let ret = libc::BPF_RET | libc::BPF_K;
            let errno = |e: i32| libc::SECCOMP_RET_ERRNO | (e as u32 & libc::SECCOMP_RET_DATA);
            let new_user = libc::CLONE_NEWUSER as u32;
            let mut filter = vec![
                instruction(load, 0, 0, DATA_ARCH),
                instruction(equal, 1, 0, AUDIT_ARCH_NATIVE),
                instruction(ret, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
                instruction(load, 0, 0, DATA_NR),
            ];
            if cfg!(target_arch = "x86_64") {
                filter.push(instruction(set, 0, 1, X32_SYSCALL_BIT));
                filter.push(instruction(ret, 0, 0, libc::SECCOMP_RET_KILL_PROCESS));
            }
            filter.extend([
                instruction(equal, 0, 1, libc::SYS_clone3 as u32),
                instruction(ret, 0, 0, errno(libc::ENOSYS)),
                // unshare jumps to the flags check; clone falls into it; any
                // other call skips the four instructions to ALLOW.
                instruction(equal, 1, 0, libc::SYS_unshare as u32),
                instruction(equal, 0, 3, libc::SYS_clone as u32),
                instruction(load, 0, 0, DATA_ARG0_LOW),
                instruction(set, 0, 1, new_user),
                instruction(ret, 0, 0, errno(libc::EPERM)),
                instruction(ret, 0, 0, libc::SECCOMP_RET_ALLOW),
            ]);
            Ok(filter)
        }
    }

    /// Install [`nested_namespace_filter`] (no_new_privs is already set; the
    /// program has one thread, so no TSYNC).
    fn install_filter() -> Result<(), Refusal> {
        let mut filter = nested_namespace_filter()?;
        let program = libc::sock_fprog {
            // The filter has at most 14 instructions.
            len: filter.len() as libc::c_ushort,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: program and its filter live through the call; the kernel
        // copies the filter and keeps no pointer to it.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                SECCOMP_NO_FLAGS,
                &program as *const libc::sock_fprog,
            )
        };
        if rc != 0 {
            return Err(Refusal::new(
                "nested_namespaces",
                format!("seccomp: {}", io::Error::last_os_error()),
            ));
        }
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
pub use program::{judge_own_folder, landlock_abi, main, SCOPE_ABI};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// The shared judge (CAD-3779 reuses it): the person's own private
    /// folder is held; one that others can write is refused, step folder.
    #[test]
    fn the_shared_folder_judge_holds_an_own_folder_and_refuses_a_shared_one() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!(
            "hv-boundary-judge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir(&base).expect("a scratch folder");
        let own = base.join("own");
        let shared = base.join("shared");
        for (folder, mode) in [(&own, 0o700), (&shared, 0o777)] {
            std::fs::create_dir(folder).expect("a folder");
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        }
        assert!(
            judge_own_folder(&own).is_ok(),
            "OBSERVED the person's own private folder refused"
        );
        let refused = judge_own_folder(&shared).expect_err("a folder others can write");
        assert_eq!(refused.step, "folder", "{}", refused.why);
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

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
            ..Plan::default()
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

    /// Member 2a's flags, written by hand so the reading needs no new field:
    /// the plan read from them writes back the very same arguments.
    #[test]
    fn a_plan_with_a_home_pins_and_kept_names_reads_back_from_its_own_arguments() {
        let written = os(&[
            "--home",
            "/h",
            "--hide",
            "/h/.lz/state",
            "--hide-except",
            "/h/.hyper",
            "versions,current,bin",
            "--read-only",
            "/h/.local/bin",
            "--pin",
            "/h/.lz",
            "--pin",
            "/h/.local",
        ]);
        let mut args = written.clone();
        args.extend(os(&["--", "/bin/sh"]));
        let parsed = Plan::parse(args);
        assert!(
            parsed.is_ok(),
            "OBSERVED the plan's own flags refused: {parsed:?}"
        );
        let (plan, program) = parsed.expect("checked above");
        assert_eq!(
            plan.to_args(),
            written,
            "OBSERVED the plan wrote back other arguments than it read"
        );
        assert_eq!(program, os(&["/bin/sh"]));
    }

    #[test]
    fn every_malformed_new_flag_is_refused() {
        for (args, why) in [
            (
                os(&["--pin", "relative", "--", "/bin/sh"]),
                "not an absolute path",
            ),
            (
                os(&["--home", "/a", "--home", "/b", "--", "/bin/sh"]),
                "named twice",
            ),
            (os(&["--home"]), "names no path"),
            (os(&["--hide-except", "/h/.hyper"]), "names no entry"),
            (
                os(&["--hide-except", "/h/.hyper", "bin,", "--", "/bin/sh"]),
                "not one entry",
            ),
            (
                os(&["--hide-except", "/h/.hyper", "a/b", "--", "/bin/sh"]),
                "not one entry",
            ),
            (
                os(&["--hide-except", "/h/.hyper", "..", "--", "/bin/sh"]),
                "not one entry",
            ),
            (
                os(&["--hide-except", "rel", "bin", "--", "/bin/sh"]),
                "not an absolute path",
            ),
        ] {
            let refused = Plan::parse(args.clone()).expect_err("refused");
            assert!(
                refused.contains(why),
                "OBSERVED {args:?} refused as {refused:?}; EXPECTED a refusal naming {why:?}"
            );
        }
    }

    /// A seccomp program run on one `seccomp_data`, by the opcodes the
    /// boundary's filter uses (and no other).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn run_filter(filter: &[libc::sock_filter], arch: u32, nr: libc::c_long, arg0: u64) -> u32 {
        let mut data = [0_u8; 64];
        data[0..4].copy_from_slice(&(nr as i32).to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        data[16..24].copy_from_slice(&arg0.to_ne_bytes());
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let set = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
        let ret = libc::BPF_RET | libc::BPF_K;
        let mut accumulator = 0_u32;
        let mut pc = 0_usize;
        loop {
            let instruction = filter
                .get(pc)
                .unwrap_or_else(|| panic!("OBSERVED the filter ran past its end at {pc}"));
            let code = u32::from(instruction.code);
            let k = instruction.k;
            if code == load {
                let at = k as usize;
                let word: [u8; 4] = data[at..at + 4].try_into().expect("four bytes");
                accumulator = u32::from_ne_bytes(word);
                pc += 1;
            } else if code == equal || code == set {
                let taken = if code == equal {
                    accumulator == k
                } else {
                    accumulator & k != 0
                };
                let skip = if taken {
                    instruction.jt
                } else {
                    instruction.jf
                };
                pc += 1 + usize::from(skip);
            } else if code == ret {
                return k;
            } else {
                panic!("OBSERVED an opcode the boundary does not use: {code:#x}");
            }
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn the_nested_namespace_filter_denies_new_user_namespaces_and_nothing_else() {
        let filter = program::nested_namespace_filter().expect("a filter on this architecture");
        let native = program::AUDIT_ARCH_NATIVE;
        let errno = |e: i32| libc::SECCOMP_RET_ERRNO | e as u32;
        let new_user = libc::CLONE_NEWUSER as u64;
        let new_ns = libc::CLONE_NEWNS as u64;
        let sigchld = libc::SIGCHLD as u64;
        let mut cases = vec![
            (
                "unshare(CLONE_NEWUSER)",
                native,
                libc::SYS_unshare,
                new_user,
                errno(libc::EPERM),
            ),
            (
                "unshare(CLONE_NEWUSER | CLONE_NEWNS)",
                native,
                libc::SYS_unshare,
                new_user | new_ns,
                errno(libc::EPERM),
            ),
            (
                "unshare(CLONE_NEWNS)",
                native,
                libc::SYS_unshare,
                new_ns,
                libc::SECCOMP_RET_ALLOW,
            ),
            (
                "clone(CLONE_NEWUSER | SIGCHLD)",
                native,
                libc::SYS_clone,
                new_user | sigchld,
                errno(libc::EPERM),
            ),
            (
                "clone(SIGCHLD)",
                native,
                libc::SYS_clone,
                sigchld,
                libc::SECCOMP_RET_ALLOW,
            ),
            ("clone3", native, libc::SYS_clone3, 0, errno(libc::ENOSYS)),
            (
                "clone3 with any word",
                native,
                libc::SYS_clone3,
                new_user,
                errno(libc::ENOSYS),
            ),
            (
                "write",
                native,
                libc::SYS_write,
                new_user,
                libc::SECCOMP_RET_ALLOW,
            ),
            (
                "write from a foreign architecture",
                native ^ 1,
                libc::SYS_write,
                0,
                libc::SECCOMP_RET_KILL_PROCESS,
            ),
        ];
        if cfg!(target_arch = "x86_64") {
            cases.push((
                "an x32 write",
                native,
                libc::SYS_write | 0x4000_0000,
                0,
                libc::SECCOMP_RET_KILL_PROCESS,
            ));
        }
        for (what, arch, nr, arg0, expected) in cases {
            let answered = run_filter(&filter, arch, nr, arg0);
            assert_eq!(
                answered, expected,
                "OBSERVED {what} answered {answered:#x}; EXPECTED {expected:#x}"
            );
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "hv-boundary-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir(&base).expect("a scratch folder");
        base
    }

    #[test]
    fn an_absent_hidden_folder_is_made_private_where_its_folder_is_the_persons_own() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        let base = scratch("hidden");
        let folder = |name: &str, mode: u32| {
            let path = base.join(name);
            std::fs::create_dir(&path).expect("a folder");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
            path
        };
        let own = folder("own", 0o700);
        let sticky = folder("sticky", 0o1777);
        let shared = folder("shared", 0o770);
        let mode = |path: &Path| {
            std::fs::symlink_metadata(path)
                .map(|meta| meta.permissions().mode() & 0o7777)
                .ok()
        };
        for (target, made) in [
            (own.join("tmux-1"), vec![own.join("tmux-1")]),
            (own.join("a/b"), vec![own.join("a"), own.join("a/b")]),
            (sticky.join("tmux-1"), vec![sticky.join("tmux-1")]),
        ] {
            let answer = program::make_hidden(&target, uid);
            assert!(
                matches!(&answer, Ok(Some(path)) if *path == target),
                "OBSERVED {} answered {answer:?}; EXPECTED it made and named",
                target.display()
            );
            for path in made {
                assert_eq!(
                    mode(&path),
                    Some(0o700),
                    "OBSERVED {} with mode {:?}; EXPECTED made 0700",
                    path.display(),
                    mode(&path)
                );
            }
        }
        let answer = program::make_hidden(&shared.join("x"), uid);
        match answer {
            Err(refusal) => assert!(
                refusal.why.contains("can be written by others"),
                "OBSERVED the refusal {refusal:?}"
            ),
            Ok(answer) => panic!(
                "OBSERVED a hidden folder under a group-writable folder answered {answer:?}; \
                 EXPECTED a refusal"
            ),
        }
        assert!(
            !shared.join("x").exists(),
            "OBSERVED a folder made under a refused one"
        );
        if uid != 0 {
            // Root's folder, writable by no one else: only root can make it.
            let answer = program::make_hidden(Path::new("/proc/hv-boundary-absent"), uid);
            assert!(matches!(answer, Ok(None)), "OBSERVED {answer:?}");
        }
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    #[test]
    fn a_home_whose_folder_the_person_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        let base = scratch("home");
        let homes = base.join("homes");
        std::fs::create_dir(&homes).expect("homes");
        std::fs::create_dir(homes.join("h")).expect("a home");
        let set = |mode: u32| {
            std::fs::set_permissions(&homes, std::fs::Permissions::from_mode(mode)).expect("mode")
        };
        set(0o755);
        let refusal = program::judge_home(&homes.join("h"), uid).expect_err("writable");
        assert_eq!(refusal.step, "home");
        set(0o555);
        if uid != 0 {
            program::judge_home(&homes.join("h"), uid).expect("not writable");
        }
        set(0o775);
        program::judge_home(&homes.join("h"), uid).expect_err("group-writable");
        set(0o755);
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    #[test]
    fn submounts_are_read_by_their_parent_id() {
        let mountinfo = "\
            22 1 0:21 / /proc rw - proc proc rw\n\
            40 22 0:30 / /proc/x rw - tmpfs tmpfs rw\n";
        assert!(program::has_submounts(mountinfo, 22));
        assert!(!program::has_submounts(mountinfo, 40));
        assert!(!program::has_submounts(mountinfo, 2));
    }

    // Member 2a, part 2: the start files.

    /// The new flags, written by hand so the reading needs no new field:
    /// red today at the first assertion (the program refuses them as
    /// unknown arguments).
    #[test]
    fn a_plan_that_makes_start_files_reads_back_from_its_own_arguments() {
        let written = os(&[
            "--home",
            "/h",
            "--login-chain",
            "/h",
            "--read-only",
            "/h/.bash_profile",
            "--read-only",
            "/h/.bash_login",
            "--read-only",
            "/h/.profile",
            "--read-only",
            "/h/.config/environment.d",
            "--read-only",
            "/h/.config/user-dirs.dirs",
            "--make-folder",
            "/h/.config/environment.d",
            "--make-file",
            "/h/.config/user-dirs.dirs",
        ]);
        let mut args = written.clone();
        args.extend(os(&["--", "/bin/sh"]));
        let parsed = Plan::parse(args);
        assert!(
            parsed.is_ok(),
            "OBSERVED the start-file flags refused: {parsed:?}"
        );
        let (plan, program) = parsed.expect("checked above");
        assert_eq!(
            plan.to_args(),
            written,
            "OBSERVED the plan wrote back other arguments than it read"
        );
        assert_eq!(program, os(&["/bin/sh"]));
    }

    /// Red today: each is refused as an unknown argument, not for its reason.
    #[test]
    fn every_malformed_start_file_flag_is_refused() {
        let chain_read_only = [
            "--read-only",
            "/h/.bash_profile",
            "--read-only",
            "/h/.bash_login",
            "--read-only",
            "/h/.profile",
        ];
        let with_chain = |rest: &[&str]| {
            let mut args = os(&chain_read_only);
            args.extend(os(rest));
            args
        };
        for (args, why) in [
            (
                os(&["--make-file", "/h/.pam_environment", "--", "/bin/sh"]),
                "/h/.pam_environment is made but not named --read-only",
            ),
            (
                os(&["--make-folder", "/h/.config/fish", "--", "/bin/sh"]),
                "/h/.config/fish is made but not named --read-only",
            ),
            (
                os(&[
                    "--login-chain",
                    "/h",
                    "--read-only",
                    "/h/.bash_profile",
                    "--read-only",
                    "/h/.profile",
                    "--",
                    "/bin/sh",
                ]),
                "/h/.bash_login is made but not named --read-only",
            ),
            (
                with_chain(&[
                    "--login-chain",
                    "/h",
                    "--login-chain",
                    "/h",
                    "--",
                    "/bin/sh",
                ]),
                "--login-chain is named twice",
            ),
            (
                os(&["--make-file", "relative", "--", "/bin/sh"]),
                "not an absolute path",
            ),
            (os(&["--login-chain"]), "names no path"),
        ] {
            let refused = Plan::parse(args.clone()).expect_err("refused");
            assert!(
                refused.contains(why),
                "OBSERVED {args:?} refused as {refused:?}; EXPECTED a refusal naming {why:?}"
            );
        }
    }

    fn mode_of(path: &Path) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(path)
            .ok()
            .map(|meta| meta.permissions().mode() & 0o7777)
    }

    /// A scratch home: the person's own, writable by no one else.
    fn scratch_home(name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let home = scratch(name);
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
            .expect("a private home");
        home
    }

    fn uid() -> u32 {
        // SAFETY: getuid cannot fail and touches no memory.
        unsafe { libc::getuid() }
    }

    /// Red only after a stub: `make_start_file` does not exist today.
    #[test]
    fn a_start_file_is_made_empty_only_in_a_folder_that_is_the_persons_own() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_home("start-files");
        let shared = base.join("shared");
        std::fs::create_dir(&shared).expect("a folder");
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770))
            .expect("its mode");
        let own = base.join("own");
        std::fs::create_dir(&own).expect("a folder");
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o700)).expect("its mode");
        // Part 3: a link is judged by its target, so this one, to a folder
        // others can write, is refused for that.
        std::os::unix::fs::symlink(&shared, base.join("link")).expect("a link");

        // Made empty, 0600, in the person's own folder; the missing folders
        // above it made 0700.
        let deep = own.join("config/user-dirs.dirs");
        let made = program::make_start_file(&deep, uid(), || Ok(Vec::new()));
        assert!(
            matches!(made, Ok(true)),
            "OBSERVED {} answered {made:?}; EXPECTED it made",
            deep.display()
        );
        assert_eq!(
            std::fs::read(&deep).ok(),
            Some(Vec::new()),
            "OBSERVED {} not made empty",
            deep.display()
        );
        assert_eq!(mode_of(&deep), Some(0o600), "OBSERVED the made file's mode");
        assert_eq!(
            mode_of(&own.join("config")),
            Some(0o700),
            "OBSERVED the made folder's mode"
        );
        let folder = own.join("config/environment.d");
        let made = program::make_start_folder(&folder, uid());
        assert!(matches!(made, Ok(true)), "OBSERVED {made:?}");
        assert_eq!(
            mode_of(&folder),
            Some(0o700),
            "OBSERVED the made folder's mode"
        );

        // What exists is never touched.
        let existing = own.join(".zshrc");
        std::fs::write(&existing, "export KEPT=1\n").expect("a start file");
        let made = program::make_start_file(&existing, uid(), || Ok(b"x".to_vec()));
        assert!(matches!(made, Ok(false)), "OBSERVED {made:?}");
        assert_eq!(
            std::fs::read_to_string(&existing).ok().as_deref(),
            Some("export KEPT=1\n"),
            "OBSERVED an existing start file changed"
        );

        // Refused, and nothing made, under a folder that is not the person's own.
        for (path, why) in [
            (shared.join("x"), "can be written by others"),
            (shared.join("a/x"), "can be written by others"),
            (
                base.join("link/x"),
                "is a symbolic link to a folder that can be written by others",
            ),
        ] {
            match program::make_start_file(&path, uid(), || Ok(Vec::new())) {
                Err(refusal) => assert!(
                    refusal.why.contains(why),
                    "OBSERVED {} refused as {refusal:?}; EXPECTED {why:?}",
                    path.display()
                ),
                Ok(made) => panic!(
                    "OBSERVED {} answered {made}; EXPECTED a refusal",
                    path.display()
                ),
            }
            assert!(
                std::fs::symlink_metadata(&path).is_err(),
                "OBSERVED {} made under a refused folder",
                path.display()
            );
        }
        assert!(
            !shared.join("a").exists(),
            "OBSERVED a folder made under a refused one"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    const PROFILE: &str = "export MARK_PROFILE=profile\n";
    const BASH_LOGIN: &str = "export MARK_BASH_LOGIN=bash_login\n";
    const BASH_PROFILE: &str = "export MARK_BASH_PROFILE=bash_profile\n";

    /// The layouts of the ruling: which of the chain's files a home holds
    /// before, and the mark a login bash shows then.
    /// A layout's name, the chain's files it holds (name, text), and the
    /// mark a login bash shows on it.
    type Layout = (
        &'static str,
        Vec<(&'static str, &'static str)>,
        Option<&'static str>,
    );

    fn login_layouts() -> [Layout; 4] {
        [
            (
                "only ~/.profile",
                vec![(".profile", PROFILE)],
                Some("MARK_PROFILE=profile"),
            ),
            (
                "only ~/.bash_login",
                vec![(".bash_login", BASH_LOGIN)],
                Some("MARK_BASH_LOGIN=bash_login"),
            ),
            ("none", vec![], None),
            (
                "an existing ~/.bash_profile",
                vec![(".bash_profile", BASH_PROFILE)],
                Some("MARK_BASH_PROFILE=bash_profile"),
            ),
        ]
    }

    fn lay_out(home: &Path, files: &[(&str, &str)]) {
        use std::os::unix::fs::PermissionsExt as _;
        for (name, text) in files {
            let path = home.join(name);
            std::fs::write(&path, text).expect("a start file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("its mode");
        }
    }

    /// Red only after a stub: `complete_login_chain` does not exist today.
    #[test]
    fn the_login_chain_is_completed_in_the_rulings_order() {
        use std::os::unix::fs::MetadataExt as _;
        for (layout, files, _) in login_layouts() {
            let home = scratch_home("chain");
            lay_out(&home, &files);
            let before = std::fs::symlink_metadata(home.join(".bash_profile")).ok();
            let answer = program::complete_login_chain(&home, uid());
            assert!(
                answer.is_ok(),
                "OBSERVED the chain refused on the layout {layout}: {answer:?}"
            );
            let read = |name: &str| std::fs::read(home.join(name)).ok();
            // Rule 1: ~/.bash_login is never made.
            let had_login = files.iter().any(|(name, _)| *name == ".bash_login");
            assert_eq!(
                read(".bash_login").is_some(),
                had_login,
                "OBSERVED ~/.bash_login made on the layout {layout}"
            );
            // Rule 2: ~/.profile exists afterwards, made empty where absent.
            let had_profile = files.iter().any(|(name, _)| *name == ".profile");
            let profile: &[u8] = if had_profile { PROFILE.as_bytes() } else { b"" };
            assert_eq!(
                read(".profile").as_deref(),
                Some(profile),
                "OBSERVED ~/.profile on the layout {layout}"
            );
            if !had_profile {
                assert_eq!(
                    mode_of(&home.join(".profile")),
                    Some(0o600),
                    "OBSERVED a made ~/.profile's mode on the layout {layout}"
                );
            }
            // Rule 3: ~/.bash_profile, where absent, the one static line.
            let bash_profile: &[u8] = if before.is_some() {
                BASH_PROFILE.as_bytes()
            } else if had_login {
                b". \"$HOME/.bash_login\"\n"
            } else {
                b". \"$HOME/.profile\"\n"
            };
            assert_eq!(
                read(".bash_profile").as_deref(),
                Some(bash_profile),
                "OBSERVED ~/.bash_profile on the layout {layout}"
            );
            let after = std::fs::symlink_metadata(home.join(".bash_profile")).expect("there");
            match &before {
                Some(before) => assert_eq!(
                    (
                        before.ino(),
                        before.mode(),
                        before.mtime(),
                        before.mtime_nsec()
                    ),
                    (after.ino(), after.mode(), after.mtime(), after.mtime_nsec()),
                    "OBSERVED an existing ~/.bash_profile touched on the layout {layout}"
                ),
                None => assert_eq!(
                    after.mode() & 0o7777,
                    0o600,
                    "OBSERVED a made ~/.bash_profile's mode on the layout {layout}"
                ),
            }
            // A second run finds nothing absent and changes nothing.
            let again = program::complete_login_chain(&home, uid());
            assert!(
                matches!(again, Ok((false, false))),
                "OBSERVED a second run answered {again:?} on the layout {layout}"
            );
            std::fs::remove_dir_all(&home).expect("the scratch folder is removed");
        }
    }

    /// What `env -i HOME=<home> PATH=/usr/bin:/bin bash -l -c 'env | sort'`
    /// prints, on both streams.
    fn login_env(home: &Path) -> (String, String) {
        let output = crate::command::child_command("/bin/bash")
            .env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .args(["-l", "-c", "env | sort"])
            .current_dir(home)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("a login bash runs");
        assert!(
            output.status.success(),
            "OBSERVED a login bash ended {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// E, namespace-free: on each layout a login bash reads the same before
    /// and after the chain is completed, and on "none" a line the person adds
    /// to `~/.profile` afterwards is read. Green with a stub that makes
    /// nothing only up to its check that the chain was made.
    #[test]
    fn a_login_shell_reads_the_same_start_files_after_the_chain_is_completed() {
        if !Path::new("/bin/bash").exists() {
            eprintln!("SKIPPED: /bin/bash is absent on this host, so no login bash can be read");
            return;
        }
        let mut layouts: Vec<_> = login_layouts()
            .into_iter()
            .map(|(layout, files, mark)| (layout, files, mark, false))
            .collect();
        layouts.push(("none, then the person edits ~/.profile", vec![], None, true));
        for (layout, files, mark, edits) in layouts {
            let home = scratch_home("login");
            lay_out(&home, &files);
            let before = login_env(&home);
            if let Some(mark) = mark {
                assert!(
                    before.0.lines().any(|line| line == mark),
                    "the detector must see {mark} before, on the layout {layout}: {before:?}"
                );
            }
            let answer = program::complete_login_chain(&home, uid());
            assert!(
                answer.is_ok(),
                "OBSERVED the chain refused on the layout {layout}: {answer:?}"
            );
            for name in [".profile", ".bash_profile"] {
                assert!(
                    home.join(name).is_file(),
                    "OBSERVED no ~/{name} after the chain was completed, on the layout {layout}"
                );
            }
            let after = login_env(&home);
            assert_eq!(
                after, before,
                "OBSERVED a login bash reads otherwise after the chain was completed, on the \
                 layout {layout}"
            );
            if edits {
                let mut profile = std::fs::OpenOptions::new()
                    .append(true)
                    .open(home.join(".profile"))
                    .expect("the person's ~/.profile");
                std::io::Write::write_all(&mut profile, b"export MARK_LATE=late\n")
                    .expect("the person's line");
                drop(profile);
                let edited = login_env(&home);
                assert!(
                    edited.0.lines().any(|line| line == "MARK_LATE=late"),
                    "OBSERVED a login bash does not read a line added to ~/.profile after the \
                     chain was completed: {edited:?}"
                );
            }
            std::fs::remove_dir_all(&home).expect("the scratch folder is removed");
        }
    }

    // Part 3: a linked config folder.

    /// A folder at `path` with `mode` exactly.
    fn folder_with_mode(path: &Path, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir(path).expect("a folder");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("its mode");
        path.to_path_buf()
    }

    /// A private home in `base` whose `.config` is a link to `target`, and
    /// the start file made through it.
    fn linked_home(base: &Path, target: &Path) -> (PathBuf, PathBuf) {
        let home = folder_with_mode(&base.join("home"), 0o700);
        std::os::unix::fs::symlink(target, home.join(".config")).expect("the link");
        let file = home.join(".config/user-dirs.dirs");
        (home, file)
    }

    /// The names in `folder`, sorted.
    fn names_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .expect("a folder")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// `answer` is a refusal under the step `folder` that names `why`.
    fn assert_refused_as_folder(answer: &Result<bool, Refusal>, what: &str, why: &str) {
        match answer {
            Err(refusal) => assert!(
                refusal.step == "folder" && refusal.why.contains(why),
                "OBSERVED {what} refused as {refusal:?}; EXPECTED step folder naming {why:?}"
            ),
            Ok(made) => panic!(
                "OBSERVED {what} answered Ok({made}); EXPECTED refused (step folder) naming {why:?}"
            ),
        }
    }

    /// (a) Red today at its first assertion: the link is refused
    /// (`folder: <home>/.config is a symbolic link`).
    #[test]
    fn a_start_file_is_made_in_the_target_of_the_persons_own_linked_config() {
        let base = scratch_home("linked-config");
        let target = folder_with_mode(&base.join("dotfiles"), 0o700);
        let (home, file) = linked_home(&base, &target);
        let made = program::make_start_file(&file, uid(), || Ok(Vec::new()));
        assert!(
            matches!(made, Ok(true)),
            "OBSERVED {} answered {made:?}; EXPECTED it made in the link's target",
            file.display()
        );
        let in_target = target.join("user-dirs.dirs");
        assert_eq!(
            std::fs::read(&in_target).ok(),
            Some(Vec::new()),
            "OBSERVED {} not made empty",
            in_target.display()
        );
        assert_eq!(
            mode_of(&in_target),
            Some(0o600),
            "OBSERVED the made file's mode"
        );
        let folder = home.join(".config/environment.d");
        let made = program::make_start_folder(&folder, uid());
        assert!(matches!(made, Ok(true)), "OBSERVED {made:?}");
        assert_eq!(
            mode_of(&target.join("environment.d")),
            Some(0o700),
            "OBSERVED the made folder's mode"
        );
        assert_eq!(
            names_in(&home),
            vec![".config".to_owned()],
            "OBSERVED something made beside the link"
        );
        assert_eq!(
            std::fs::read_link(home.join(".config")).ok(),
            Some(target.clone()),
            "OBSERVED the link changed"
        );
        assert_eq!(
            names_in(&target),
            vec!["environment.d".to_owned(), "user-dirs.dirs".to_owned()],
            "OBSERVED the link's target holds otherwise"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// (b) Refused today too, but as `… is a symbolic link`: red today for
    /// its reason. Root gives a scratch folder to `nobody`; anyone else links
    /// to `/usr`, which root owns and they cannot write.
    #[test]
    fn a_linked_config_whose_target_is_not_the_persons_own_is_refused() {
        use std::os::unix::fs::MetadataExt as _;
        let base = scratch_home("linked-foreign");
        let target = if uid() == 0 {
            let target = folder_with_mode(&base.join("foreign"), 0o700);
            std::os::unix::fs::chown(&target, Some(65534), Some(65534)).expect("given to nobody");
            target
        } else {
            let usr = PathBuf::from("/usr");
            match std::fs::metadata(&usr) {
                Ok(meta)
                    if meta.uid() != uid()
                        && meta.mode() & 0o022 == 0
                        && std::fs::symlink_metadata(usr.join("user-dirs.dirs")).is_err() =>
                {
                    usr
                }
                _ => {
                    eprintln!(
                        "SKIPPED: /usr is absent, the person's own, writable by others or holds \
                         user-dirs.dirs, so no folder of another can be linked"
                    );
                    std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
                    return;
                }
            }
        };
        let (home, file) = linked_home(&base, &target);
        let answer = program::make_start_file(&file, uid(), || Ok(Vec::new()));
        assert_refused_as_folder(
            &answer,
            "a link to a folder of another",
            "is a symbolic link to a folder that is not the person's own",
        );
        assert!(
            std::fs::symlink_metadata(target.join("user-dirs.dirs")).is_err(),
            "OBSERVED a file made in {}, which is not the person's own",
            target.display()
        );
        assert_eq!(
            names_in(&home),
            vec![".config".to_owned()],
            "OBSERVED something made beside the link"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// (c) Refused today too, but as `… is a symbolic link`: red today for
    /// its reason.
    #[test]
    fn a_linked_config_whose_target_others_can_write_is_refused() {
        for (mode, who) in [(0o777, "others"), (0o775, "the group")] {
            let base = scratch_home("linked-shared");
            let target = folder_with_mode(&base.join("dotfiles"), mode);
            let (home, file) = linked_home(&base, &target);
            let answer = program::make_start_file(&file, uid(), || Ok(Vec::new()));
            assert_refused_as_folder(
                &answer,
                &format!("a link to a folder {who} can write"),
                "is a symbolic link to a folder that can be written by others",
            );
            assert!(
                names_in(&target).is_empty(),
                "OBSERVED {:?} made in a folder {who} can write",
                names_in(&target)
            );
            assert_eq!(
                names_in(&home),
                vec![".config".to_owned()],
                "OBSERVED something made beside the link"
            );
            std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
        }
    }

    /// (d) Red only after a stub: the seam does not exist today. The link is
    /// swapped, at the seam, for one to another folder of the person's own
    /// that passes every check on the target: only the re-read of the link's
    /// (device, inode) refuses it.
    #[test]
    fn a_linked_config_swapped_between_the_judge_and_the_open_is_refused() {
        use std::cell::Cell;
        use std::rc::Rc;
        let base = scratch_home("linked-swap");
        let first = folder_with_mode(&base.join("first"), 0o700);
        let second = folder_with_mode(&base.join("second"), 0o700);
        let (home, file) = linked_home(&base, &first);
        let swapped = Rc::new(Cell::new(false));
        {
            let (home, second, swapped) = (home.clone(), second.clone(), Rc::clone(&swapped));
            program::set_between_judge_and_open(move || {
                // Made beside the old link, then renamed over it: a new
                // inode, never the old one's number reused.
                let beside = home.join(".config.swap");
                std::os::unix::fs::symlink(&second, &beside).expect("the second link");
                std::fs::rename(&beside, home.join(".config")).expect("swapped");
                swapped.set(true);
            });
        }
        let answer = program::make_start_file(&file, uid(), || Ok(Vec::new()));
        assert!(
            swapped.get(),
            "the detector must swap the link, but the seam did not run: {answer:?}"
        );
        assert_refused_as_folder(
            &answer,
            "a link swapped between the judge and the open",
            "changed while it was judged",
        );
        for folder in [&first, &second] {
            assert!(
                names_in(folder).is_empty(),
                "OBSERVED {:?} made in {}",
                names_in(folder),
                folder.display()
            );
        }
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// (e) Refused today too, but as `… is a symbolic link`: red today for
    /// its reason.
    #[test]
    fn a_dangling_linked_config_is_refused_and_its_target_never_made() {
        let base = scratch_home("linked-dangling");
        let target = base.join("missing");
        let (home, file) = linked_home(&base, &target);
        let answer = program::make_start_file(&file, uid(), || Ok(Vec::new()));
        assert_refused_as_folder(
            &answer,
            "a dangling link",
            "is a symbolic link whose target does not exist",
        );
        assert!(
            std::fs::symlink_metadata(&target).is_err(),
            "OBSERVED the dangling link's target made"
        );
        assert_eq!(
            names_in(&home),
            vec![".config".to_owned()],
            "OBSERVED something made beside the link"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// Red only after a stub: `make_start_entries` answers nothing today. A
    /// file made through a linked `~/.config` is bound where its own
    /// descriptor said it was, inside the link's target.
    #[test]
    fn a_start_file_made_through_a_linked_config_is_bound_where_it_was_made() {
        let base = scratch_home("linked-bind");
        let target = folder_with_mode(&base.join("dotfiles"), 0o700);
        let (_home, file) = linked_home(&base, &target);
        let plan = Plan {
            make_files: vec![file.clone()],
            read_only: vec![file.clone()],
            ..Plan::default()
        };
        let made = program::make_start_entries(&plan, uid()).expect("made through the link");
        let places: Vec<(PathBuf, PathBuf)> = made
            .iter()
            .map(|entry| (entry.path.clone(), entry.at.clone()))
            .collect();
        let expected = std::fs::canonicalize(&target)
            .expect("the target")
            .join("user-dirs.dirs");
        assert_eq!(
            places,
            vec![(file, expected)],
            "OBSERVED the made entries' places {places:?}; EXPECTED the file's own place in the \
             link's target"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    // Part 4: link entries held in place, and the private system folders.

    /// (a) Red only after a stub: `links_on_the_way` is new. A link that is
    /// the planned path's own folder (`~/.config`) and one further up
    /// (`~/.local`, above `~/.local/bin` and `~/.local/share/throttle`) are
    /// both found, each once; a home without links answers none.
    #[test]
    fn every_link_between_the_home_and_a_planned_path_is_found() {
        let base = scratch_home("links-on-the-way");
        let dotfiles = base.join("dotfiles/config");
        std::fs::create_dir_all(&dotfiles).expect("the dotfiles");
        let local_real = folder_with_mode(&base.join("local-real"), 0o700);
        let home = folder_with_mode(&base.join("home"), 0o700);
        std::os::unix::fs::symlink(&dotfiles, home.join(".config")).expect("~/.config, a link");
        std::os::unix::fs::symlink(&local_real, home.join(".local")).expect("~/.local, a link");
        let planned: Vec<PathBuf> = [
            ".config/user-dirs.dirs",
            ".config/environment.d",
            ".local/bin",
            ".local/share/throttle",
        ]
        .iter()
        .map(|path| home.join(path))
        .collect();
        let found = program::links_on_the_way(&planned, &home);
        let through: Vec<String> = planned
            .iter()
            .map(
                |path| match found.iter().find(|link| path.starts_with(link)) {
                    Some(link) => format!("{} through {}", path.display(), link.display()),
                    None => format!("{} through no link", path.display()),
                },
            )
            .collect();
        assert_eq!(
            found,
            vec![home.join(".config"), home.join(".local")],
            "OBSERVED the links on the way {found:?} ({through:?}); EXPECTED ~/.config and \
             ~/.local, which every planned path resolves through"
        );
        let plain = folder_with_mode(&base.join("plain"), 0o700);
        folder_with_mode(&plain.join(".config"), 0o700);
        let found = program::links_on_the_way(
            &[
                plain.join(".config/user-dirs.dirs"),
                plain.join(".local/bin"),
            ],
            &plain,
        );
        assert!(
            found.is_empty(),
            "OBSERVED the links {found:?} in a home that has none"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// (b) Red only after a stub: `link_pin_outcome` is new. The kernel's
    /// answer to a bind onto a link is unmeasured until a reading on
    /// rust-node-userns, so every error refuses the boundary.
    #[test]
    fn a_link_the_kernel_will_not_hold_in_place_refuses_the_boundary() {
        let link = Path::new("/h/.config");
        let answer =
            program::link_pin_outcome(link, Err(io::Error::from_raw_os_error(libc::EINVAL)));
        match answer {
            Err(refusal) => assert!(
                refusal.step == "folder"
                    && refusal
                        .why
                        .starts_with("a linked folder cannot be held in place: /h/.config ("),
                "OBSERVED the refusal {refusal:?}; EXPECTED step folder, \"a linked folder cannot \
                 be held in place: /h/.config (...)\""
            ),
            Ok(()) => panic!(
                "OBSERVED a refused bind onto a link accepted; EXPECTED the boundary refused \
                 (step folder)"
            ),
        }
        let held = program::link_pin_outcome(link, Ok(()));
        assert!(
            held.is_ok(),
            "OBSERVED a link held in place refused: {held:?}"
        );
    }

    /// rocket-review's F1 on 2a: a cover whose path exists but cannot be
    /// read refuses the boundary; it is never dropped while the shell still
    /// runs contained. The path is made unreadable by a link that loops,
    /// which refuses even root (a folder made 0000 would not). An absent
    /// path is still left out.
    #[test]
    fn a_cover_whose_path_cannot_be_read_refuses_the_boundary() {
        let base = scratch_home("unreadable-cover");
        std::os::unix::fs::symlink("loop", base.join("loop")).expect("a link that loops");
        let credential = base.join("loop/.credentials.json");
        let plan = Plan {
            hide_files: vec![credential.clone()],
            ..Plan::default()
        };
        match program::mounts_for(&plan) {
            Err(refusal) => assert!(
                refusal.step == "folder" && refusal.why.contains("cannot be read to be covered"),
                "OBSERVED the refusal {refusal:?}; EXPECTED step folder, \"… cannot be read to be covered\""
            ),
            Ok(mounts) => panic!(
                "OBSERVED the preparation drop the cover of {} and go on with {mounts:?}; EXPECTED the boundary refused",
                credential.display()
            ),
        }
        let absent = Plan {
            hide_files: vec![base.join("absent/.credentials.json")],
            ..Plan::default()
        };
        assert!(
            program::mounts_for(&absent).is_ok(),
            "an absent cover is left out, not refused"
        );
    }

    /// (P2) Red today at its first assertion: the preparation refuses the
    /// linked `~/.config` (`folder: … is a symbolic link`) unless `throttle`
    /// and `throttle-rc` already exist under it.
    #[test]
    fn an_absent_hidden_folder_under_a_linked_config_is_made_in_the_links_target() {
        let base = scratch_home("linked-hidden");
        let target = folder_with_mode(&base.join("dotfiles"), 0o700);
        let (home, _) = linked_home(&base, &target);
        let plan = Plan {
            hide: vec![
                home.join(".config/throttle"),
                home.join(".config/throttle-rc"),
            ],
            ..Plan::default()
        };
        let mounts = match program::mounts_for(&plan) {
            Ok(mounts) => mounts,
            Err(refusal) => panic!(
                "OBSERVED the preparation refused as {refusal:?}; EXPECTED throttle and \
                 throttle-rc made in the link's target"
            ),
        };
        let canonical = std::fs::canonicalize(&target).expect("the target");
        for name in ["throttle", "throttle-rc"] {
            assert_eq!(
                mode_of(&target.join(name)),
                Some(0o700),
                "OBSERVED {name} in the link's target with mode {:?}; EXPECTED made 0700",
                mode_of(&target.join(name))
            );
            let expected = ("hide", canonical.join(name), None);
            assert!(
                mounts.contains(&expected),
                "OBSERVED the mounts {mounts:?}; EXPECTED {expected:?}"
            );
        }
        assert_eq!(
            names_in(&home),
            vec![".config".to_owned()],
            "OBSERVED something made beside the link"
        );
        assert_eq!(
            std::fs::read_link(home.join(".config")).ok(),
            Some(target.clone()),
            "OBSERVED the link changed"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// (f) Red only after a stub: the owner seam is new. A test cannot give
    /// a link to another person, so the seam makes the link read as
    /// another's; the target passes every check.
    #[test]
    fn a_linked_config_whose_link_is_not_the_persons_own_is_refused() {
        let base = scratch_home("linked-owner");
        let target = folder_with_mode(&base.join("dotfiles"), 0o700);
        let (home, file) = linked_home(&base, &target);
        program::set_link_owner(Some(uid().wrapping_add(1)));
        let answer = program::make_start_file(&file, uid(), || Ok(Vec::new()));
        program::set_link_owner(None);
        assert_refused_as_folder(
            &answer,
            "a link another person owns",
            "is a symbolic link that is not the person's own",
        );
        assert!(
            names_in(&target).is_empty(),
            "OBSERVED {:?} made through a link another person owns",
            names_in(&target)
        );
        assert_eq!(
            names_in(&home),
            vec![".config".to_owned()],
            "OBSERVED something made beside the link"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// (f) Green today: the sticky check is part 3's. Held here so a plant
    /// that removes it goes red.
    #[test]
    fn a_linked_config_whose_target_is_sticky_is_refused() {
        let base = scratch_home("linked-sticky");
        let target = folder_with_mode(&base.join("dotfiles"), 0o1700);
        assert_eq!(
            mode_of(&target),
            Some(0o1700),
            "the detector must make a sticky folder of the person's own"
        );
        let (home, file) = linked_home(&base, &target);
        let answer = program::make_start_file(&file, uid(), || Ok(Vec::new()));
        assert_refused_as_folder(
            &answer,
            "a link to a sticky folder",
            "is a symbolic link to a folder that is sticky",
        );
        assert!(
            names_in(&target).is_empty(),
            "OBSERVED {:?} made in a sticky folder",
            names_in(&target)
        );
        assert_eq!(
            names_in(&home),
            vec![".config".to_owned()],
            "OBSERVED something made beside the link"
        );
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// Red only after a stub: the link pin is new. The preparation and the
    /// holds need no namespace, so the mount list shows the link entry held
    /// as itself, beside the cover made through it.
    #[test]
    fn a_linked_folder_on_the_way_is_held_as_a_link_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_home("link-pin");
        let homes = folder_with_mode(&base.join("homes"), 0o700);
        let home = folder_with_mode(&homes.join("h"), 0o700);
        let target = folder_with_mode(&home.join("config-real"), 0o700);
        folder_with_mode(&target.join("throttle"), 0o700);
        std::os::unix::fs::symlink("config-real", home.join(".config")).expect("the link");
        // The home check: the folder that holds the home is not writable.
        std::fs::set_permissions(&homes, std::fs::Permissions::from_mode(0o555))
            .expect("the homes folder");
        let plan = Plan {
            home: Some(home.clone()),
            hide: vec![home.join(".config/throttle")],
            ..Plan::default()
        };
        let mounts = program::mounts_for(&plan);
        std::fs::set_permissions(&homes, std::fs::Permissions::from_mode(0o700))
            .expect("the homes folder, writable again");
        let mounts = mounts.unwrap_or_else(|refusal| {
            panic!("OBSERVED the preparation refused as {refusal:?}; EXPECTED the link held")
        });
        let canonical = std::fs::canonicalize(&home).expect("the home");
        for expected in [
            ("link_pin", canonical.join(".config"), None),
            ("hide", canonical.join("config-real/throttle"), None),
        ] {
            assert!(
                mounts.contains(&expected),
                "OBSERVED the mounts {mounts:?}; EXPECTED {expected:?}"
            );
        }
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// Red only after a stub: the private folders are new. Each is made
    /// 0700 (with the missing folder above it) and bound onto its system
    /// folder, last and in order; one under a folder others can write, and
    /// one that is a link, are refused.
    #[test]
    fn a_private_folder_is_made_private_and_bound_onto_its_system_folder() {
        let base = scratch_home("private");
        let sessions = folder_with_mode(&base.join("sessions"), 0o700);
        let session = sessions.join("s1");
        let plan = Plan {
            private_tmp: Some(session.join("tmp")),
            private_var_tmp: Some(session.join("var-tmp")),
            private_shm: Some(session.join("shm")),
            ..Plan::default()
        };
        let mounts = program::mounts_for(&plan).unwrap_or_else(|refusal| {
            panic!("OBSERVED the private folders refused as {refusal:?}; EXPECTED made and bound")
        });
        assert_eq!(
            mode_of(&session),
            Some(0o700),
            "OBSERVED the session's folder mode"
        );
        let mut expected = Vec::new();
        for (name, onto, step) in [
            ("tmp", "/tmp", "private_tmp"),
            ("var-tmp", "/var/tmp", "private_var_tmp"),
            ("shm", "/dev/shm", "private_shm"),
        ] {
            let made = session.join(name);
            assert_eq!(
                mode_of(&made),
                Some(0o700),
                "OBSERVED {} with mode {:?}; EXPECTED made 0700",
                made.display(),
                mode_of(&made)
            );
            expected.push((
                step,
                std::fs::canonicalize(onto).expect("the system folder"),
                Some(std::fs::canonicalize(&made).expect("the made folder")),
            ));
        }
        let last = &mounts[mounts.len().saturating_sub(3)..];
        assert_eq!(
            last,
            expected.as_slice(),
            "OBSERVED the mounts {mounts:?}; EXPECTED the three private folders bound last, in order"
        );
        let shared = folder_with_mode(&base.join("shared"), 0o777);
        match program::make_private_folder(
            &shared.join("tmp"),
            Path::new("/tmp"),
            "private_tmp",
            uid(),
        ) {
            Err(refusal) => assert!(
                refusal.why.contains("can be written by others"),
                "OBSERVED the refusal {refusal:?}; EXPECTED one naming the shared folder"
            ),
            Ok(_) => panic!("OBSERVED a private folder made under a folder others can write"),
        }
        assert!(
            !shared.join("tmp").exists(),
            "OBSERVED a folder made under a refused one"
        );
        let linked = base.join("linked-tmp");
        std::os::unix::fs::symlink(&sessions, &linked).expect("a link");
        match program::make_private_folder(&linked, Path::new("/tmp"), "private_tmp", uid()) {
            Err(refusal) => assert!(
                refusal.why.contains("is a symbolic link"),
                "OBSERVED the refusal {refusal:?}; EXPECTED one naming the link"
            ),
            Ok(_) => panic!("OBSERVED a link taken as a private folder"),
        }
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    /// Red today at its first assertion: the flags are unknown arguments.
    #[test]
    fn a_plan_with_private_folders_and_bind_ins_reads_back_from_its_own_arguments() {
        let written = os(&[
            "--home",
            "/h",
            "--private-tmp",
            "/h/.hyper/state/reactor/sessions/s/tmp",
            "--private-var-tmp",
            "/h/.hyper/state/reactor/sessions/s/var-tmp",
            "--private-shm",
            "/h/.hyper/state/reactor/sessions/s/shm",
            "--private-runtime",
            "/run/user/1000",
            "--bind-in",
            "/run/user/1000/ssh-agent.sock",
        ]);
        let mut args = written.clone();
        args.extend(os(&["--", "/bin/sh"]));
        let parsed = Plan::parse(args);
        assert!(
            parsed.is_ok(),
            "OBSERVED the part 4 flags refused: {parsed:?}"
        );
        let (plan, _) = parsed.expect("checked above");
        assert_eq!(
            plan.to_args(),
            written,
            "OBSERVED the plan wrote back other arguments than it read"
        );
        assert_eq!(
            plan.private_tmp,
            Some(PathBuf::from("/h/.hyper/state/reactor/sessions/s/tmp"))
        );
        assert_eq!(plan.private_runtime, Some(PathBuf::from("/run/user/1000")));
        assert_eq!(
            plan.bind_in,
            vec![PathBuf::from("/run/user/1000/ssh-agent.sock")]
        );
    }

    /// Red today: each is refused as an unknown argument, not for its reason.
    #[test]
    fn every_malformed_private_folder_flag_is_refused() {
        for (args, why) in [
            (
                os(&["--private-tmp", "relative", "--", "/bin/sh"]),
                "not an absolute path",
            ),
            (
                os(&[
                    "--private-tmp",
                    "/a",
                    "--private-tmp",
                    "/b",
                    "--",
                    "/bin/sh",
                ]),
                "--private-tmp is named twice",
            ),
            (
                os(&[
                    "--private-var-tmp",
                    "/a",
                    "--private-var-tmp",
                    "/b",
                    "--",
                    "/bin/sh",
                ]),
                "--private-var-tmp is named twice",
            ),
            (os(&["--private-shm"]), "names no path"),
            (
                os(&[
                    "--private-runtime",
                    "/a",
                    "--private-runtime",
                    "/b",
                    "--",
                    "/bin/sh",
                ]),
                "--private-runtime is named twice",
            ),
            (
                os(&["--bind-in", "relative", "--", "/bin/sh"]),
                "not an absolute path",
            ),
        ] {
            let refused = Plan::parse(args.clone()).expect_err("refused");
            assert!(
                refused.contains(why),
                "OBSERVED {args:?} refused as {refused:?}; EXPECTED a refusal naming {why:?}"
            );
        }
    }
}
