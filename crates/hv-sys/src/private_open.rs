//! Judge a private file or folder by the handle a caller acts on.
//!
//! [`open_private`] opens `path` read-only with `O_NOFOLLOW`, `O_NONBLOCK` and
//! `O_CLOEXEC` (plus `O_DIRECTORY` for a folder), then judges the handle it
//! opened with [`judge`]: the right kind, owned by this process's effective
//! uid, and no group or other bit at all (`mode & 0o077 == 0`). It returns that
//! same handle, so a caller reads what was judged and not a path resolved
//! again. [`judge`] gives the same verdict on a handle the caller already
//! holds, for example after it tightened read and execute bits with `fchmod`
//! on that handle.
//!
//! The module judges only: it never changes a mode, an owner or a byte. A link
//! at the last component is refused as [`PrivateOpenError::Link`] and never
//! followed; a FIFO or other special file opens without blocking and is
//! refused as the wrong kind. The limit: `O_NOFOLLOW` covers the last component
//! only, so a caller judges each folder above it the same way when that
//! matters (5a-17, rocket-review's T1 to T3 and P1).
//!
//! [`read_private_beneath`] reads a private file under a folder the caller
//! names, walking a relative path one component at a time from held
//! handles: every component is opened relative to the folder handle before
//! it with `O_NOFOLLOW`, so a link anywhere on the way is refused and never
//! followed; the file's own folder is judged private on its handle, then the
//! file on its handle, and the bytes are read from that same handle with a
//! bound. Its refusal says which side refused, the folder or the file (the
//! pairing fact's two words, `folder` and `unsafe_file`; integration's and
//! lanes-relay's ruling of 21 November 2026). It is portable unix; Linux's
//! [`crate::beneath`] is not needed for a walk that refuses every link.
//!
//! Two libc calls of its own, `openat` and `fstatat`, each with its SAFETY
//! line; everything else is std.

use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path};

/// What the object must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A real directory.
    Dir,
}

/// Why an object is not private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateOpenError {
    /// The last component is a symbolic link; it was not followed.
    Link,
    /// It is not the kind asked for (a FIFO, a device, a folder for a file).
    WrongKind,
    /// Another uid owns it.
    ForeignOwner { owner: u32 },
    /// The group or others have a bit on it; `mode` is its permission bits.
    OpenToOthers { mode: u32 },
    /// It could not be opened or read; the I/O kind only, no path or bytes.
    Io(io::ErrorKind),
}

impl fmt::Display for PrivateOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link => write!(f, "it is a link"),
            Self::WrongKind => write!(f, "it is not the kind expected"),
            Self::ForeignOwner { owner } => write!(f, "it belongs to uid {owner}"),
            Self::OpenToOthers { mode } => {
                write!(f, "the group or others have access to it (mode {mode:04o})")
            }
            Self::Io(kind) => write!(f, "it can't be opened ({kind})"),
        }
    }
}

impl std::error::Error for PrivateOpenError {}

/// The verdict on facts a handle's `fstat` gave: the kind matched, the owner,
/// this process's effective uid and the mode. Pure, so the uid case is tested
/// without a second uid.
pub fn verdict(is_kind: bool, owner: u32, euid: u32, mode: u32) -> Result<(), PrivateOpenError> {
    if !is_kind {
        Err(PrivateOpenError::WrongKind)
    } else if owner != euid {
        Err(PrivateOpenError::ForeignOwner { owner })
    } else if mode & 0o077 != 0 {
        Err(PrivateOpenError::OpenToOthers {
            mode: mode & 0o7777,
        })
    } else {
        Ok(())
    }
}

/// Judge a handle the caller holds: `fstat` it and give [`verdict`] for this
/// process's effective uid. Nothing is reopened by path.
pub fn judge(file: &File, kind: Kind) -> Result<(), PrivateOpenError> {
    let meta = file
        .metadata()
        .map_err(|error| PrivateOpenError::Io(error.kind()))?;
    let file_type = meta.file_type();
    let is_kind = match kind {
        Kind::File => file_type.is_file(),
        Kind::Dir => file_type.is_dir(),
    };
    verdict(
        is_kind,
        meta.uid(),
        crate::local_socket::effective_uid(),
        meta.mode(),
    )
}

/// Open `path` without following a link at its last component and without
/// blocking, judge the handle, and return it. See the module documentation.
pub fn open_private(path: &Path, kind: Kind) -> Result<File, PrivateOpenError> {
    let mut flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    if kind == Kind::Dir {
        flags |= libc::O_DIRECTORY;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) => PrivateOpenError::Link,
            // With O_DIRECTORY, Linux answers ENOTDIR for a link as well as
            // for a non-folder; lstat (which follows nothing) tells them apart.
            Some(libc::ENOTDIR) => match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => PrivateOpenError::Link,
                _ => PrivateOpenError::WrongKind,
            },
            _ => PrivateOpenError::Io(error.kind()),
        })?;
    judge(&file, kind)?;
    Ok(file)
}

/// Which held handle a [`read_private_beneath`] refused on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateReadError {
    /// A folder on the way (a link, not a folder, or not openable), or the
    /// file's own folder judged not private.
    Folder(PrivateOpenError),
    /// The file: a link, not a regular file, not private, or not readable.
    File(PrivateOpenError),
}

impl fmt::Display for PrivateReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder(error) => write!(f, "a folder on the way: {error}"),
            Self::File(error) => write!(f, "the file: {error}"),
        }
    }
}

impl std::error::Error for PrivateReadError {}

/// Read the private file at `relative` under the folder `root`, at most
/// `max + 1` bytes, so a file longer than `max` reaches the caller longer
/// than `max`. `Ok(None)` when the file or any folder on the way does not
/// exist. Every component is opened relative to the handle before it with
/// `O_NOFOLLOW` (a link anywhere is refused), the file's own folder is judged
/// private on its handle ([`judge`]), then the file on its handle, which is
/// the handle read. `root` itself must be a real folder at its last
/// component. Every folder on the walk, `root` included, must be the
/// effective uid's, judged on its handle (integration's ruling: a folder
/// another uid holds could swap the euid's own folders between two reads);
/// their modes are not judged, since a home's layout may leave them 0755.
/// `relative` is plain names only (no `..`, `.`, root or prefix): anything
/// else is refused as the file's [`PrivateOpenError::Io`] `InvalidInput`.
pub fn read_private_beneath(
    root: &Path,
    relative: &Path,
    max: usize,
) -> Result<Option<Vec<u8>>, PrivateReadError> {
    read_beneath_as(root, relative, max, crate::local_socket::effective_uid())
}

/// [`read_private_beneath`] with the uid the walk's folders must belong to
/// given, so a test can show a foreign owner without a second uid.
fn read_beneath_as(
    root: &Path,
    relative: &Path,
    max: usize,
    euid: u32,
) -> Result<Option<Vec<u8>>, PrivateReadError> {
    let invalid = || PrivateReadError::File(PrivateOpenError::Io(io::ErrorKind::InvalidInput));
    let mut names = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => {
                names.push(CString::new(name.as_bytes()).map_err(|_| invalid())?);
            }
            _ => return Err(invalid()),
        }
    }
    let Some(file_name) = names.pop() else {
        return Err(invalid());
    };
    let mut folder = match OpenOptions::new()
        .read(true)
        .custom_flags(DIR_FLAGS)
        .open(root)
    {
        Ok(folder) => folder,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(PrivateReadError::Folder(open_refusal(&error, || {
                std::fs::symlink_metadata(root).is_ok_and(|meta| meta.file_type().is_symlink())
            })));
        }
    };
    owned_by(&folder, euid).map_err(PrivateReadError::Folder)?;
    for name in &names {
        folder = match open_in(&folder, name, DIR_FLAGS) {
            Ok(next) => next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(PrivateReadError::Folder(open_refusal(&error, || {
                    is_link_in(&folder, name)
                })));
            }
        };
        owned_by(&folder, euid).map_err(PrivateReadError::Folder)?;
    }
    judge(&folder, Kind::Dir).map_err(PrivateReadError::Folder)?;
    let file = match open_in(&folder, &file_name, FILE_FLAGS) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(PrivateReadError::File(open_refusal(&error, || {
                is_link_in(&folder, &file_name)
            })));
        }
    };
    judge(&file, Kind::File).map_err(PrivateReadError::File)?;
    let bound = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(bound)
        .read_to_end(&mut bytes)
        .map_err(|error| PrivateReadError::File(PrivateOpenError::Io(error.kind())))?;
    Ok(Some(bytes))
}

const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
const FILE_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

/// The refusal an open answered: a link (ELOOP, or ENOTDIR when `is_link`
/// says the name is a link), the wrong kind (ENOTDIR otherwise), or the I/O
/// kind.
fn open_refusal(error: &io::Error, is_link: impl FnOnce() -> bool) -> PrivateOpenError {
    match error.raw_os_error() {
        Some(libc::ELOOP) => PrivateOpenError::Link,
        Some(libc::ENOTDIR) if is_link() => PrivateOpenError::Link,
        Some(libc::ENOTDIR) => PrivateOpenError::WrongKind,
        _ => PrivateOpenError::Io(error.kind()),
    }
}

/// The held folder belongs to `euid`, read on its handle.
fn owned_by(folder: &File, euid: u32) -> Result<(), PrivateOpenError> {
    let owner = folder
        .metadata()
        .map_err(|error| PrivateOpenError::Io(error.kind()))?
        .uid();
    if owner == euid {
        Ok(())
    } else {
        Err(PrivateOpenError::ForeignOwner { owner })
    }
}

/// `openat` of one name relative to the held folder.
fn open_in(folder: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: the folder's descriptor is borrowed and open for the call; name
    // is NUL-terminated and outlives it; no creation flag is passed, so no
    // mode argument is read.
    let raw = unsafe { libc::openat(folder.as_raw_fd(), name.as_ptr(), flags) };
    if raw == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat returns a fresh descriptor no one else owns;
    // ownership moves here.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

/// Whether `name` in the held folder is a symbolic link, read without
/// following it (to tell a link from a non-folder after ENOTDIR).
fn is_link_in(folder: &File, name: &CStr) -> bool {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the folder's descriptor is borrowed and open, name is
    // NUL-terminated, and stat is writable, aligned storage for one stat,
    // which a successful call initializes.
    let rc = unsafe {
        libc::fstatat(
            folder.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    // SAFETY: rc == 0 means fstatat initialized the storage.
    rc == 0 && (unsafe { stat.assume_init() }.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "hv-sys-po-{}-{}-{tag}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).expect("scratch");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("mode");
            Self(path)
        }

        fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, bytes).expect("file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("mode");
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_private_file_opens_and_its_handle_reads_its_bytes() {
        let scratch = Scratch::new("ok");
        let path = scratch.file("copy", b"bytes", 0o600);
        let mut file = open_private(&path, Kind::File).expect("a private file");
        let mut read = Vec::new();
        file.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"bytes");
    }

    #[test]
    fn a_link_at_the_name_is_refused_and_not_followed() {
        let scratch = Scratch::new("link");
        let target = scratch.file("target", b"bytes", 0o600);
        let link = scratch.0.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        assert_eq!(
            open_private(&link, Kind::File).err(),
            Some(PrivateOpenError::Link)
        );
        let dir_link = scratch.0.join("dir-link");
        std::os::unix::fs::symlink(&scratch.0, &dir_link).expect("link");
        assert_eq!(
            open_private(&dir_link, Kind::Dir).err(),
            Some(PrivateOpenError::Link)
        );
    }

    #[test]
    fn a_file_the_group_or_others_can_read_is_refused() {
        let scratch = Scratch::new("open");
        for mode in [0o640, 0o604, 0o660] {
            let path = scratch.file(&format!("copy-{mode:o}"), b"bytes", mode);
            assert_eq!(
                open_private(&path, Kind::File).err(),
                Some(PrivateOpenError::OpenToOthers { mode }),
                "OBSERVED a file at {mode:04o} judged private"
            );
        }
    }

    #[test]
    fn a_folder_open_to_the_group_is_refused_and_a_private_one_opens() {
        let scratch = Scratch::new("dir");
        let open = scratch.0.join("open");
        std::fs::create_dir(&open).expect("folder");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).expect("mode");
        assert_eq!(
            open_private(&open, Kind::Dir).err(),
            Some(PrivateOpenError::OpenToOthers { mode: 0o750 })
        );
        assert!(open_private(&scratch.0, Kind::Dir).is_ok());
    }

    #[test]
    fn another_kind_is_refused_and_a_fifo_does_not_block() {
        let scratch = Scratch::new("kind");
        let file = scratch.file("file", b"bytes", 0o600);
        assert_eq!(
            open_private(&file, Kind::Dir).err(),
            Some(PrivateOpenError::WrongKind)
        );
        assert_eq!(
            open_private(&scratch.0, Kind::File).err(),
            Some(PrivateOpenError::WrongKind)
        );
        let fifo = scratch.0.join("fifo");
        let made = crate::command::child_command("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "mkfifo");
        assert_eq!(
            open_private(&fifo, Kind::File).err(),
            Some(PrivateOpenError::WrongKind)
        );
    }

    #[test]
    fn a_missing_path_is_an_io_answer() {
        let scratch = Scratch::new("missing");
        assert_eq!(
            open_private(&scratch.0.join("absent"), Kind::File).err(),
            Some(PrivateOpenError::Io(io::ErrorKind::NotFound))
        );
    }

    /// The handle returned keeps the object it opened: a file renamed over the
    /// path after the call is not what the caller reads. (Whether the function
    /// itself reopens by path between its judgement and its return is not
    /// seen here: that window cannot be entered from a test.)
    #[test]
    fn the_handle_returned_is_the_object_judged_not_the_path_again() {
        let scratch = Scratch::new("swap");
        let path = scratch.file("copy", b"judged", 0o600);
        let mut file = open_private(&path, Kind::File).expect("a private file");
        let other = scratch.file("other", b"swapped", 0o600);
        std::fs::rename(&other, &path).expect("swap the path");
        let mut read = Vec::new();
        file.read_to_end(&mut read).expect("read");
        assert_eq!(
            read, b"judged",
            "OBSERVED the swapped file read; EXPECTED the judged handle's bytes"
        );
    }

    /// P1: a handle the caller tightened itself is judged again as it stands.
    #[test]
    fn judge_gives_the_verdict_on_a_held_handle_after_it_is_tightened() {
        let scratch = Scratch::new("judge");
        let path = scratch.file("copy", b"bytes", 0o644);
        let file = File::open(&path).expect("open");
        assert_eq!(
            judge(&file, Kind::File).err(),
            Some(PrivateOpenError::OpenToOthers { mode: 0o644 })
        );
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .expect("fchmod on the handle");
        assert!(judge(&file, Kind::File).is_ok());
    }

    #[test]
    fn another_uids_object_is_refused_whatever_its_mode() {
        assert_eq!(
            verdict(true, 0, 1000, 0o600),
            Err(PrivateOpenError::ForeignOwner { owner: 0 })
        );
        assert_eq!(verdict(true, 1000, 1000, 0o600), Ok(()));
        assert_eq!(
            verdict(false, 1000, 1000, 0o600),
            Err(PrivateOpenError::WrongKind)
        );
    }

    const PAIRED: &str = "state/hypervibe-service/devices/paired";

    /// A home with `state/hypervibe-service/devices/` (0700) and, when
    /// given, `paired` at `mode`.
    fn pairing_home(tag: &str, paired: Option<(&[u8], u32)>) -> Scratch {
        let scratch = Scratch::new(tag);
        let devices = scratch.0.join("state/hypervibe-service/devices");
        std::fs::create_dir_all(&devices).expect("folders");
        std::fs::set_permissions(&devices, std::fs::Permissions::from_mode(0o700)).expect("mode");
        if let Some((bytes, mode)) = paired {
            let path = devices.join("paired");
            std::fs::write(&path, bytes).expect("paired");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("mode");
        }
        scratch
    }

    #[test]
    fn a_private_file_beneath_is_read_from_its_judged_handle() {
        let home = pairing_home("rb-live", Some((b"paired 1 7\n", 0o600)));
        assert_eq!(
            read_private_beneath(&home.0, Path::new(PAIRED), 64),
            Ok(Some(b"paired 1 7\n".to_vec()))
        );
    }

    #[test]
    fn an_absent_file_or_folder_beneath_is_none() {
        let home = pairing_home("rb-absent", None);
        assert_eq!(
            read_private_beneath(&home.0, Path::new(PAIRED), 64),
            Ok(None)
        );
        let bare = Scratch::new("rb-bare");
        assert_eq!(
            read_private_beneath(&bare.0, Path::new(PAIRED), 64),
            Ok(None)
        );
    }

    #[test]
    fn a_file_longer_than_the_bound_reaches_the_caller_one_byte_longer() {
        let home = pairing_home("rb-long", Some((&[b'x'; 100], 0o600)));
        let read = read_private_beneath(&home.0, Path::new(PAIRED), 10)
            .expect("read")
            .expect("present");
        assert_eq!(
            read.len(),
            11,
            "OBSERVED {} bytes; EXPECTED max + 1",
            read.len()
        );
    }

    #[test]
    fn a_file_open_to_others_or_a_link_is_refused_on_the_file_side() {
        let home = pairing_home("rb-open", Some((b"paired 1 7\n", 0o640)));
        assert_eq!(
            read_private_beneath(&home.0, Path::new(PAIRED), 64),
            Err(PrivateReadError::File(PrivateOpenError::OpenToOthers {
                mode: 0o640
            }))
        );
        let linked = pairing_home("rb-flink", None);
        let target = linked.file("target", b"paired 1 7\n", 0o600);
        std::os::unix::fs::symlink(&target, linked.0.join(PAIRED)).expect("link");
        assert_eq!(
            read_private_beneath(&linked.0, Path::new(PAIRED), 64),
            Err(PrivateReadError::File(PrivateOpenError::Link))
        );
    }

    /// service-device's gap: a linked devices/ holding a good file is refused
    /// on the folder side, never followed to the good file.
    #[test]
    fn a_linked_folder_holding_a_good_file_is_refused_on_the_folder_side() {
        let home = pairing_home("rb-dlink", None);
        let elsewhere = home.0.join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("folder");
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let good = elsewhere.join("paired");
        std::fs::write(&good, b"paired 1 7\n").expect("good");
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let devices = home.0.join("state/hypervibe-service/devices");
        std::fs::remove_dir(&devices).expect("remove");
        std::os::unix::fs::symlink(&elsewhere, &devices).expect("link");
        assert_eq!(
            read_private_beneath(&home.0, Path::new(PAIRED), 64),
            Err(PrivateReadError::Folder(PrivateOpenError::Link)),
            "OBSERVED the linked folder followed or refused on the wrong side"
        );
        // A link higher up is refused the same way.
        let high = pairing_home("rb-hlink", None);
        let moved = high.0.join("moved");
        std::fs::rename(high.0.join("state"), &moved).expect("move");
        std::os::unix::fs::symlink(&moved, high.0.join("state")).expect("link");
        assert_eq!(
            read_private_beneath(&high.0, Path::new(PAIRED), 64),
            Err(PrivateReadError::Folder(PrivateOpenError::Link))
        );
    }

    #[test]
    fn a_folder_open_to_the_group_is_refused_on_the_folder_side() {
        let home = pairing_home("rb-dopen", Some((b"paired 1 7\n", 0o600)));
        std::fs::set_permissions(
            home.0.join("state/hypervibe-service/devices"),
            std::fs::Permissions::from_mode(0o750),
        )
        .expect("mode");
        assert_eq!(
            read_private_beneath(&home.0, Path::new(PAIRED), 64),
            Err(PrivateReadError::Folder(PrivateOpenError::OpenToOthers {
                mode: 0o750
            }))
        );
    }

    #[test]
    fn a_relative_path_that_is_not_plain_names_is_refused() {
        let home = pairing_home("rb-names", Some((b"paired 1 7\n", 0o600)));
        for relative in ["", "../paired", "./paired", "/etc/passwd"] {
            assert_eq!(
                read_private_beneath(&home.0, Path::new(relative), 64),
                Err(PrivateReadError::File(PrivateOpenError::Io(
                    io::ErrorKind::InvalidInput
                ))),
                "OBSERVED {relative:?} read"
            );
        }
    }

    /// integration's ruling: a folder on the walk held by another uid
    /// refuses on the folder side. CI cannot chown, so the walk is asked for
    /// a uid that is not this process's: every folder then reads foreign,
    /// and the first one (the root) refuses.
    #[test]
    fn a_folder_on_the_walk_held_by_another_uid_refuses_on_the_folder_side() {
        let home = pairing_home("rb-owner", Some((b"paired 1 7\n", 0o600)));
        let euid = crate::local_socket::effective_uid();
        let other = euid.wrapping_add(1);
        assert_eq!(
            read_beneath_as(&home.0, Path::new(PAIRED), 64, other),
            Err(PrivateReadError::Folder(PrivateOpenError::ForeignOwner {
                owner: euid
            })),
            "OBSERVED a walk through folders of another uid read"
        );
        assert_eq!(
            read_beneath_as(&home.0, Path::new(PAIRED), 64, euid),
            Ok(Some(b"paired 1 7\n".to_vec()))
        );
    }
}
