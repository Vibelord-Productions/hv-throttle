//! A walk from `/` down to one file below a home, on held handles, with the
//! verdict on every step left to an injected judge (row 5a-16 member 2).
//!
//! The installation record's trust rule (hypervibe-service's 1b) judges every
//! folder from `/`: above the home a folder may be root's or the starting
//! uid's, from the home down only the starting uid's, and the record itself
//! by its own rule. That rule lives with its owner (hv-contracts'
//! `installation_record`); this module holds none of it. It gives the judge
//! the facts of each step and stops at the first step the judge refuses.
//!
//! Every step is a handle the walk holds, never a second look by path:
//!
//! - each name is opened from its parent's handle with
//!   `O_PATH | O_NOFOLLOW`, so a link opens as the link itself and is judged
//!   as one, and a rename between the look and the next step cannot swap
//!   the folder the walk descends through;
//! - the step's facts come from `fstat` on that handle: its owner, its whole
//!   `st_mode` (the sticky bit included) and its kind;
//! - the last name is opened for reading, `O_RDONLY | O_NOFOLLOW |
//!   O_NONBLOCK`, from its parent's handle; its `fstat` is the judged look,
//!   and the bytes come from that same handle, at most `max + 1` of them.
//!   Where that open fails, the last name is looked at by `O_PATH` so the
//!   judge still sees what is there, and an error stays an error.
//!
//! What the walk answers ([`Walked`]): the bytes; absent, only at a name
//! whose every ancestor the judge let through; the judge's own refusal; a
//! step that could not be opened or read; or a file larger than `max`.
//!
//! `O_PATH` needs search permission on the parent alone, as a look by
//! `lstat` does, so a step the caller may not search fails at the same name.
//! Linux only: `O_PATH` is Linux's.

use std::ffi::CString;
use std::io::{self, Read as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

/// What a step's handle is, from its `st_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    /// A folder.
    Folder,
    /// A regular file.
    File,
    /// A symbolic link, opened as itself (`O_PATH | O_NOFOLLOW`).
    Link,
    /// Anything else: a FIFO, a socket, a device.
    Other,
}

impl StepKind {
    fn of_mode(mode: u32) -> Self {
        match mode & libc::S_IFMT {
            libc::S_IFDIR => Self::Folder,
            libc::S_IFREG => Self::File,
            libc::S_IFLNK => Self::Link,
            _ => Self::Other,
        }
    }
}

/// The facts of one step, as the judge is given them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step<'a> {
    /// The step's path, from `/`.
    pub path: &'a Path,
    /// True from the home's own last name down; false above it (`/` is
    /// inside only when the home is `/`).
    pub inside_home: bool,
    /// True on the file the walk reads.
    pub last: bool,
    /// The owner, from `fstat` on the step's handle.
    pub uid: u32,
    /// The whole `st_mode`, from `fstat` on the step's handle.
    pub mode: u32,
    /// The kind, from that `st_mode`.
    pub kind: StepKind,
}

/// What a walk answered.
#[derive(Debug)]
pub enum Walked<C> {
    /// Every step was let through; the bytes read from the judged handle.
    Bytes(Vec<u8>),
    /// `at` is not there, and every step above it was let through.
    Absent { at: PathBuf },
    /// The judge refused a step, with its own cause.
    NotTrusted(C),
    /// A step could not be opened, looked at or read: anything other than
    /// absent, after every step above it was let through.
    Unreadable { at: PathBuf, error: io::Error },
    /// The file holds more than `max` bytes.
    TooLarge { at: PathBuf },
}

/// Walk from `/` to `home`, then to `relative` below it, judging each step,
/// and read the file at its end (at most `max` bytes).
///
/// `home` is absolute and `relative` relative; neither may hold `..`. A
/// path that breaks that rule is answered [`Walked::Unreadable`] with
/// `InvalidInput` before anything is opened.
pub fn walk_judged<C>(
    home: &Path,
    relative: &Path,
    max: usize,
    mut judge: impl FnMut(&Step<'_>) -> Result<(), C>,
) -> Walked<C> {
    let Some(names) = names_of(home, relative) else {
        return Walked::Unreadable {
            at: home.join(relative),
            error: io::Error::new(
                io::ErrorKind::InvalidInput,
                "the home must be absolute and the record's path relative, with no `..`",
            ),
        };
    };
    let home_names = names.home;
    let all: Vec<&std::ffi::OsStr> = names.all;
    let root = Path::new("/");
    let mut folder = match open_root() {
        Ok(fd) => fd,
        Err(error) => {
            return Walked::Unreadable {
                at: root.to_path_buf(),
                error,
            };
        }
    };
    match stat(folder_fd(&folder)) {
        Ok(stat) => {
            let step = step_of(root, home_names == 0, false, &stat);
            if let Err(cause) = judge(&step) {
                return Walked::NotTrusted(cause);
            }
        }
        Err(error) => {
            return Walked::Unreadable {
                at: root.to_path_buf(),
                error,
            };
        }
    }
    let mut path = root.to_path_buf();
    for (index, name) in all.iter().enumerate() {
        path.push(name);
        let last = index + 1 == all.len();
        let inside_home = index + 1 >= home_names;
        let Ok(c_name) = CString::new(name.as_bytes()) else {
            return Walked::Unreadable {
                at: path,
                error: io::Error::new(io::ErrorKind::InvalidInput, "a name holds a NUL byte"),
            };
        };
        if last {
            return read_last(
                folder_fd(&folder),
                &c_name,
                &path,
                inside_home,
                max,
                &mut judge,
            );
        }
        let next = match open_at(folder_fd(&folder), &c_name, PATH_FLAGS) {
            Ok(fd) => fd,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                return Walked::Absent { at: path };
            }
            Err(error) => return Walked::Unreadable { at: path, error },
        };
        match stat(folder_fd(&next)) {
            Ok(stat) => {
                let step = step_of(&path, inside_home, false, &stat);
                if let Err(cause) = judge(&step) {
                    return Walked::NotTrusted(cause);
                }
            }
            Err(error) => return Walked::Unreadable { at: path, error },
        }
        folder = next;
    }
    // `names_of` never gives an empty list: the record's path has a name.
    Walked::Unreadable {
        at: path,
        error: io::Error::new(io::ErrorKind::InvalidInput, "the record's path is empty"),
    }
}

/// The last name: opened for reading from its parent's handle, judged on
/// that handle, read from it.
fn read_last<C>(
    parent: BorrowedFd<'_>,
    name: &CString,
    path: &Path,
    inside_home: bool,
    max: usize,
    judge: &mut impl FnMut(&Step<'_>) -> Result<(), C>,
) -> Walked<C> {
    let handle = match open_at(parent, name, READ_FLAGS) {
        Ok(fd) => fd,
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
            return Walked::Absent {
                at: path.to_path_buf(),
            };
        }
        Err(error) => return look_at_unopened(parent, name, path, inside_home, error, judge),
    };
    let stat = match stat(folder_fd(&handle)) {
        Ok(stat) => stat,
        Err(error) => {
            return Walked::Unreadable {
                at: path.to_path_buf(),
                error,
            };
        }
    };
    let step = step_of(path, inside_home, true, &stat);
    if let Err(cause) = judge(&step) {
        return Walked::NotTrusted(cause);
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    match std::fs::File::from(handle)
        .take(limit)
        .read_to_end(&mut bytes)
    {
        Ok(_) if bytes.len() > max => Walked::TooLarge {
            at: path.to_path_buf(),
        },
        Ok(_) => Walked::Bytes(bytes),
        Err(error) => Walked::Unreadable {
            at: path.to_path_buf(),
            error,
        },
    }
}

/// The last name could not be opened for reading (a link refuses
/// `O_NOFOLLOW`, an owner may lack the read bit): look at it by `O_PATH`, so
/// the judge sees what is there, and keep the open's error otherwise.
fn look_at_unopened<C>(
    parent: BorrowedFd<'_>,
    name: &CString,
    path: &Path,
    inside_home: bool,
    open_error: io::Error,
    judge: &mut impl FnMut(&Step<'_>) -> Result<(), C>,
) -> Walked<C> {
    let unreadable = |error| Walked::Unreadable {
        at: path.to_path_buf(),
        error,
    };
    let Ok(look) = open_at(parent, name, PATH_FLAGS) else {
        return unreadable(open_error);
    };
    let Ok(stat) = stat(folder_fd(&look)) else {
        return unreadable(open_error);
    };
    let step = step_of(path, inside_home, true, &stat);
    match judge(&step) {
        Err(cause) => Walked::NotTrusted(cause),
        Ok(()) => unreadable(open_error),
    }
}

/// Each step's handle: the name itself, never what a link names.
const PATH_FLAGS: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// The last name, for reading; never blocks on a FIFO.
const READ_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

struct Names<'a> {
    /// How many of `all` belong to the home.
    home: usize,
    all: Vec<&'a std::ffi::OsStr>,
}

/// The home's names after `/`, then the record's; `None` for a home that is
/// not absolute, a record path that is not relative, a `..`, or no record
/// name.
fn names_of<'a>(home: &'a Path, relative: &'a Path) -> Option<Names<'a>> {
    if !home.is_absolute() || relative.is_absolute() {
        return None;
    }
    let mut all = Vec::new();
    for component in home.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => all.push(name),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    let home_count = all.len();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => all.push(name),
            Component::RootDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    (all.len() > home_count).then_some(Names {
        home: home_count,
        all,
    })
}

fn step_of<'a>(path: &'a Path, inside_home: bool, last: bool, stat: &libc::stat) -> Step<'a> {
    Step {
        path,
        inside_home,
        last,
        uid: stat.st_uid,
        mode: stat.st_mode,
        kind: StepKind::of_mode(stat.st_mode),
    }
}

fn folder_fd(fd: &OwnedFd) -> BorrowedFd<'_> {
    use std::os::fd::AsFd as _;
    fd.as_fd()
}

/// `/`, by an `O_PATH` handle.
fn open_root() -> io::Result<OwnedFd> {
    // SAFETY: the path is a NUL-terminated literal and the flags are plain
    // integers; open returns a new descriptor or -1.
    let raw = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful open returns a fresh descriptor no one else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// `openat` of one name relative to the held folder.
fn open_at(folder: BorrowedFd<'_>, name: &CString, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: the folder descriptor is borrowed for the call and the name is
    // a valid NUL-terminated string; openat returns a new descriptor or -1.
    let raw = unsafe { libc::openat(folder.as_raw_fd(), name.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat returns a fresh descriptor no one else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// `fstat` of a held handle (an `O_PATH` one included).
fn stat(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor is borrowed for the call and the storage is
    // large enough for one `stat`.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: rc == 0 means fstat initialized the storage.
    Ok(unsafe { stat.assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{symlink, MetadataExt as _, PermissionsExt as _};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A scratch home of its own under the test's temporary folder.
    struct Home(PathBuf);

    impl Home {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "hv-sys-judged-walk-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(path.join("state/hypervibe-service")).expect("home");
            Self(path)
        }

        fn record(&self, bytes: &[u8]) -> PathBuf {
            let path = self.0.join("state/hypervibe-service/local.json");
            std::fs::write(&path, bytes).expect("record");
            path
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = make_all_searchable(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_all_searchable(path: &Path) -> io::Result<()> {
        for entry in std::fs::read_dir(path)?.flatten() {
            let meta = entry.path().symlink_metadata()?;
            if meta.is_dir() {
                std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o700))?;
                make_all_searchable(&entry.path())?;
            }
        }
        Ok(())
    }

    const RECORD: &str = "state/hypervibe-service/local.json";

    /// What the lenient judge keeps of a step: path, inside_home, last, uid,
    /// mode, kind.
    type Seen = (PathBuf, bool, bool, u32, u32, StepKind);

    /// A judge that lets everything through and keeps what it saw.
    fn seen(steps: &mut Vec<Seen>) -> impl FnMut(&Step<'_>) -> Result<(), String> + '_ {
        move |step| {
            steps.push((
                step.path.to_path_buf(),
                step.inside_home,
                step.last,
                step.uid,
                step.mode,
                step.kind,
            ));
            Ok(())
        }
    }

    fn lstat_kind(meta: &std::fs::Metadata) -> StepKind {
        StepKind::of_mode(meta.mode())
    }

    /// integration's condition 2 for the walk: every step's facts on the
    /// held handle equal what a look by `lstat` at the same path gives, and
    /// the steps run from `/` to the record with the home's line drawn at
    /// the home's own last name.
    #[test]
    fn every_step_on_its_handle_has_the_facts_a_look_by_path_gives() {
        let home = Home::new("parity");
        let record = home.record(b"{}");
        let mut steps = Vec::new();
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, seen(&mut steps));
        assert!(
            matches!(walked, Walked::Bytes(ref b) if b == b"{}"),
            "OBSERVED {walked:?}"
        );
        let expected: Vec<PathBuf> = std::iter::once(PathBuf::from("/"))
            .chain(
                record
                    .ancestors()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .skip(1)
                    .map(Path::to_path_buf),
            )
            .collect();
        let paths: Vec<PathBuf> = steps.iter().map(|s| s.0.clone()).collect();
        assert_eq!(paths, expected, "OBSERVED the steps walked");
        for (path, inside_home, last, uid, mode, kind) in &steps {
            let meta = path.symlink_metadata().expect("lstat");
            assert_eq!(
                (*uid, *mode, *kind),
                (meta.uid(), meta.mode(), lstat_kind(&meta)),
                "OBSERVED the facts of {} on its handle; EXPECTED the look by path",
                path.display()
            );
            assert_eq!(
                *inside_home,
                path.starts_with(&home.0),
                "inside_home at {}",
                path.display()
            );
            assert_eq!(*last, path == &record, "last at {}", path.display());
        }
    }

    /// A link at a folder step is judged as the link and never followed:
    /// a judge that refuses it stops the walk with its cause, and a judge
    /// that lets everything through still never reads the link's target.
    #[test]
    fn a_link_on_the_way_is_judged_as_a_link_and_never_followed() {
        let home = Home::new("link-folder");
        let elsewhere = Home::new("link-target");
        elsewhere.record(b"theirs");
        std::fs::remove_dir_all(home.0.join("state")).expect("state");
        symlink(elsewhere.0.join("state"), home.0.join("state")).expect("link");

        let refused = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            if step.kind == StepKind::Link {
                Err(step.path.to_path_buf())
            } else {
                Ok(())
            }
        });
        assert!(
            matches!(refused, Walked::NotTrusted(ref at) if at == &home.0.join("state")),
            "OBSERVED {refused:?}"
        );

        let mut steps = Vec::new();
        let lenient = walk_judged(&home.0, Path::new(RECORD), 1024, seen(&mut steps));
        assert!(
            !matches!(lenient, Walked::Bytes(_)),
            "OBSERVED the link's target read through a link: {lenient:?}"
        );
        assert!(
            matches!(lenient, Walked::Unreadable { .. }),
            "OBSERVED {lenient:?}"
        );
    }

    /// The record itself as a link: judged as a link, never read through.
    #[test]
    fn a_record_that_is_a_link_is_judged_as_a_link_and_never_read_through() {
        let home = Home::new("link-record");
        let elsewhere = Home::new("link-record-target");
        let target = elsewhere.record(b"theirs");
        symlink(&target, home.0.join(RECORD)).expect("link");
        let mut kinds = Vec::new();
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            if step.last {
                kinds.push(step.kind);
            }
            Ok::<(), ()>(())
        });
        assert_eq!(kinds, [StepKind::Link], "OBSERVED the record's kind");
        assert!(!matches!(walked, Walked::Bytes(_)), "OBSERVED {walked:?}");
    }

    /// Absent only under steps the judge let through; under a refused one
    /// the answer is the judge's cause, never absent.
    #[test]
    fn absent_is_answered_only_below_steps_the_judge_let_through() {
        let home = Home::new("absent");
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, |_| Ok::<(), ()>(()));
        assert!(
            matches!(walked, Walked::Absent { ref at } if at == &home.0.join(RECORD)),
            "OBSERVED {walked:?}"
        );
        let walked = walk_judged(&home.0, Path::new("state/missing/local.json"), 1024, |_| {
            Ok::<(), ()>(())
        });
        assert!(
            matches!(walked, Walked::Absent { ref at } if at == &home.0.join("state/missing")),
            "OBSERVED {walked:?}"
        );
        let state = home.0.join("state");
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            if step.path == state {
                Err("state refused")
            } else {
                Ok(())
            }
        });
        assert!(
            matches!(walked, Walked::NotTrusted("state refused")),
            "OBSERVED absent, or another answer, under a refused folder: {walked:?}"
        );
    }

    /// The bytes come from the handle the judge saw: a file put in the
    /// record's place after the judge's verdict is never what is read.
    #[test]
    fn the_bytes_come_from_the_judged_handle() {
        let home = Home::new("handle");
        let record = home.record(b"judged");
        let other = home.0.join("state/hypervibe-service/other.json");
        std::fs::write(&other, b"swapped").expect("other");
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            if step.last {
                std::fs::rename(&other, &record).expect("swap");
            }
            Ok::<(), ()>(())
        });
        assert!(
            matches!(walked, Walked::Bytes(ref b) if b == b"judged"),
            "OBSERVED {walked:?}"
        );
    }

    /// At most `max` bytes: one more is too large.
    #[test]
    fn a_record_one_byte_over_the_bound_is_too_large() {
        let home = Home::new("large");
        home.record(&[b'x'; 9]);
        let walked = walk_judged(&home.0, Path::new(RECORD), 8, |_| Ok::<(), ()>(()));
        assert!(
            matches!(walked, Walked::TooLarge { .. }),
            "OBSERVED {walked:?}"
        );
        let walked = walk_judged(&home.0, Path::new(RECORD), 9, |_| Ok::<(), ()>(()));
        assert!(
            matches!(walked, Walked::Bytes(ref b) if b.len() == 9),
            "OBSERVED {walked:?}"
        );
    }

    /// A FIFO in the record's place is judged as Other and never blocks.
    #[test]
    fn a_fifo_in_the_records_place_is_judged_as_other_and_never_blocks() {
        let home = Home::new("fifo");
        let path = CString::new(home.0.join(RECORD).as_os_str().as_bytes()).expect("path");
        // SAFETY: a valid NUL-terminated path and a plain mode.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0, "mkfifo");
        let mut kinds = Vec::new();
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            if step.last {
                kinds.push(step.kind);
                return Err("not a file");
            }
            Ok(())
        });
        assert_eq!(kinds, [StepKind::Other]);
        assert!(
            matches!(walked, Walked::NotTrusted("not a file")),
            "OBSERVED {walked:?}"
        );
    }

    /// A folder the walk may not search: the step below it is unreadable,
    /// after the judge saw the folder itself.
    #[test]
    fn a_folder_the_caller_may_not_search_makes_the_step_below_it_unreadable() {
        let home = Home::new("search");
        home.record(b"{}");
        let state = home.0.join("state");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            // root searches every folder; the case is not reachable here.
            return;
        }
        let mut judged_state = false;
        let walked = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            judged_state |= step.path == state;
            Ok::<(), ()>(())
        });
        assert!(judged_state, "the folder itself was judged");
        assert!(
            matches!(walked, Walked::Unreadable { ref at, .. } if at == &state.join("hypervibe-service")),
            "OBSERVED {walked:?}"
        );
    }

    /// `/` is root's, judged first, and inside the home only for a home of `/`.
    #[test]
    fn the_root_is_judged_first_and_is_outside_any_home_but_the_root() {
        let home = Home::new("root");
        home.record(b"{}");
        let mut first = None;
        let _ = walk_judged(&home.0, Path::new(RECORD), 1024, |step| {
            first.get_or_insert((
                step.path.to_path_buf(),
                step.inside_home,
                step.uid,
                step.kind,
            ));
            Ok::<(), ()>(())
        });
        assert_eq!(
            first,
            Some((PathBuf::from("/"), false, 0, StepKind::Folder))
        );
    }

    /// Paths that break the rule are refused before anything is opened.
    #[test]
    fn a_relative_home_or_a_parent_step_is_refused_before_any_open() {
        let mut judged = 0;
        for (home, relative) in [
            ("relative/home", RECORD),
            ("/abs/home", "/abs/record"),
            ("/abs/../home", RECORD),
            ("/abs/home", "state/../local.json"),
            ("/abs/home", ""),
        ] {
            let walked = walk_judged(Path::new(home), Path::new(relative), 1024, |_| {
                judged += 1;
                Ok::<(), ()>(())
            });
            assert!(
                matches!(walked, Walked::Unreadable { ref error, .. } if error.kind() == io::ErrorKind::InvalidInput),
                "OBSERVED {home} + {relative}: {walked:?}"
            );
        }
        assert_eq!(judged, 0, "nothing was judged");
    }
}
