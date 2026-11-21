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
//! std and the existing libc constants only; no `unsafe` of its own.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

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
}
