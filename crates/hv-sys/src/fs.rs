//! A file opened for reading that follows no link at its last component, and
//! the uploads place's staging: a private folder, and a new file written up
//! to a bound.
//!
//! [`open_regular_nofollow`] opens `path` read-only with `O_NOFOLLOW` and
//! `O_NONBLOCK`, then decides on the OPENED descriptor, never on the path:
//! its `fstat` must be a regular file, and the device and inode it returns
//! come from that same `fstat`. A directory opens read-only on Linux, so it is
//! refused by that check, as are a FIFO, a socket and a device; `O_NONBLOCK`
//! keeps a FIFO planted at the path from hanging the open and changes nothing
//! for a regular file's reads.
//!
//! The limit: `O_NOFOLLOW` covers the LAST component only. A link in a parent
//! folder is still followed, so a caller that must not follow one checks the
//! folders itself (their owner and mode, from the root down), or uses
//! `beneath` where Linux allows it. This works on every unix, macOS too.
//!
//! # Staging (row 5c-18 (3); Reactor's conditions, 21 November 2026)
//!
//! `hyper session add-file` streams standard input into the session's
//! staging folder as the person's own uid, then asks the service to keep the
//! staged file. [`ensure_private_dir`] makes and checks the folder below the
//! machine folder; [`write_bounded_new`] creates one new file in it and copies
//! at most the bound; [`random_bytes`] gives the entropy the staged name is
//! minted from. Each folder is judged by W1's rule ([`private_folder_verdict`]):
//! a real folder (no link), of the effective uid, writable by no group and no
//! other user; the staging folder itself is exactly 0700. Only the effective
//! uid can write any folder on that path, so no other user can swap a folder
//! between the check and the create, and the create follows no link at the
//! file. std and the existing libc only, no `unsafe` of its own. The service
//! trusts none of what the client wrote: it re-opens the staged file and
//! counts and digests it itself.
//!
//! # Room (row 5c-18 step 2; hypervibe-service and service-device, 22 Nov 2026)
//!
//! [`free_bytes`] is the one reading of the room an unprivileged writer has on
//! the filesystem that holds a path: the safe writer's least-free-room check
//! and the add-file keeper's room check both call it, so there is one answer.
//! It opens the path with `O_NOFOLLOW` (a link there is refused, never
//! followed) and `O_NONBLOCK`, and asks `fstatvfs` about that descriptor:
//! `f_bavail` (the blocks free to a writer without privilege, not `f_bfree`)
//! times `f_frsize`, saturating. Its one `unsafe` call is that `fstatvfs`.
//!
//! # The place's one writer (row 5c-18 step 2; rocket-review's A1 condition)
//!
//! [`write_into_place`] keeps one file in the session's uploads place
//! (`hv_contracts::upload::place_dir`). Before any byte it refuses: a name
//! that is not one plain component or begins with a dot; a file over the
//! per-file limit ([`PlaceWriteError::TooLarge`]); a session total or a
//! filesystem room past its limit ([`PlaceWriteError::PlaceFull`], room read
//! by [`free_bytes`]); a place that is not this user's exactly-0700 folder
//! (W1's rule). It then writes a new hidden temp file at 0600 (no exec bit),
//! following no link, of exactly the length named, syncs it, and links it to
//! the final name: a link never overwrites, so a name that stands (a file or
//! a link) is refused and left as it was. The temp is removed on success
//! and on every failure, and the folder is synced after the link. When that
//! sync fails, the name just linked is removed again and the answer is the
//! sync's error, so an error always means nothing was kept and the caller's
//! session total stays right (hypervibe-service's read of 22 November). The
//! one exception is a removal that fails as well: the name then stands and
//! is not counted, and the error is still the sync's.
//!
//! The limits are the contract's boundaries, inclusive at the limit: a file
//! of exactly the per-file limit, a session total of exactly its limit, and
//! a room of exactly the minimum free plus the length are kept. The two limit
//! refusals are the contract's two words (`too_large`, `place_full`); the
//! caller, which holds the contract, maps them. The caller's own check on the
//! declared size runs before the first byte; this writer is the second check,
//! on the bytes.
//!
//! Two things are the caller's:
//!
//! * **One write at a time per session.** `session_used` comes from the
//!   caller, so two writes at once could both pass the session limit. The
//!   caller holds the session's keeper lock across the call.
//! * **Temp files left by a crash.** A crash mid-write leaves a
//!   `.writing-<hex>` file in the place. A given name never begins with a
//!   dot, so the two never collide; a listing of the place skips dot names,
//!   and the keeper removes stale `.writing-*` files when it opens a place.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Open `path` for reading, following no link at its last component, and
/// answer the file with its device and inode, read from the opened
/// descriptor. Anything but a regular file is refused with
/// [`io::ErrorKind::InvalidInput`]; a link at the last component is refused
/// by the open itself.
pub fn open_regular_nofollow(path: &Path) -> io::Result<(File, u64, u64)> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok((file, opened.dev(), opened.ino()))
}

/// Why a private folder or a bounded new file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundedWriteError {
    /// More than `bound` bytes came; the file was removed whole.
    OverBound {
        /// The bound, in bytes.
        bound: u64,
    },
    /// A folder on the way is not this user's private folder, or a name or a
    /// relative path is not one this act takes: the reason.
    NotPrivate(String),
    /// The operating system refused, by kind; anything written was removed.
    Io(io::ErrorKind),
}

/// W1's rule for one folder, as a pure verdict: a real folder (not a link),
/// owned by `euid`, writable by no group and no other user, and exactly 0700
/// when `exact` asks it. `mode` is the folder's `st_mode`.
pub fn private_folder_verdict(
    is_dir: bool,
    is_symlink: bool,
    owner: u32,
    mode: u32,
    euid: u32,
    exact: bool,
) -> Result<(), String> {
    if is_symlink {
        return Err("is a link".to_owned());
    }
    if !is_dir {
        return Err("is not a folder".to_owned());
    }
    if owner != euid {
        return Err(format!("belongs to uid {owner}, not {euid}"));
    }
    let permissions = mode & 0o7777;
    if permissions & 0o022 != 0 {
        return Err(format!("is writable by others (mode {permissions:o})"));
    }
    if exact && permissions != 0o700 {
        return Err(format!("is mode {permissions:o}, not 700"));
    }
    Ok(())
}

/// Judge the folder at `path` by [`private_folder_verdict`], from its own
/// `lstat`, never through a link.
fn check_folder(path: &Path, euid: u32, exact: bool) -> Result<(), BoundedWriteError> {
    use std::os::unix::fs::MetadataExt as _;

    let meta =
        std::fs::symlink_metadata(path).map_err(|error| BoundedWriteError::Io(error.kind()))?;
    let kind = meta.file_type();
    private_folder_verdict(
        kind.is_dir(),
        kind.is_symlink(),
        meta.uid(),
        meta.mode(),
        euid,
        exact,
    )
    .map_err(|reason| BoundedWriteError::NotPrivate(format!("{} {reason}", path.display())))
}

/// Make `home/rel` a private folder and answer its path. The machine folder
/// `home` and every existing folder below it are judged by W1's rule; each
/// missing one is created at 0700 and judged again after the create (a link
/// or a foreign folder that raced in is refused); the last must be exactly
/// 0700. `rel` is relative, of plain components only.
pub fn ensure_private_dir(home: &Path, rel: &Path) -> Result<PathBuf, BoundedWriteError> {
    use std::os::unix::fs::DirBuilderExt as _;

    let parts: Vec<_> = rel.components().collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(BoundedWriteError::NotPrivate(format!(
            "{} is not a relative path of plain folder names",
            rel.display()
        )));
    }
    let euid = crate::local_socket::effective_uid();
    check_folder(home, euid, false)?;
    let mut path = home.to_path_buf();
    let last = parts.len() - 1;
    for (index, part) in parts.into_iter().enumerate() {
        path.push(part);
        let exact = index == last;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => check_folder(&path, euid, exact)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(BoundedWriteError::Io(error.kind())),
                }
                check_folder(&path, euid, exact)?;
            }
            Err(error) => return Err(BoundedWriteError::Io(error.kind())),
        }
    }
    Ok(path)
}

/// Create `dir/name` as a new file of mode 0600, following no link, and copy
/// at most `bound` bytes of `reader` into it; answer the bytes written. `dir`
/// is judged again by W1's rule and must be exactly 0700; `name` is one
/// component. A name that exists, even as a link, is refused by the
/// exclusive create. Past the bound, or on any error after the create, the
/// file is removed whole.
pub fn write_bounded_new(
    dir: &Path,
    name: &str,
    reader: &mut impl Read,
    bound: u64,
) -> Result<u64, BoundedWriteError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(BoundedWriteError::NotPrivate(format!(
            "{name:?} is not one file name"
        )));
    }
    check_folder(dir, crate::local_socket::effective_uid(), true)?;
    let path = dir.join(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| BoundedWriteError::Io(error.kind()))?;
    let copied = io::copy(
        &mut reader.by_ref().take(bound.saturating_add(1)),
        &mut file,
    )
    .and_then(|written| file.sync_all().map(|()| written));
    drop(file);
    match copied {
        Ok(written) if written > bound => {
            let _ = std::fs::remove_file(&path);
            Err(BoundedWriteError::OverBound { bound })
        }
        Ok(written) => Ok(written),
        Err(error) => {
            let _ = std::fs::remove_file(&path);
            Err(BoundedWriteError::Io(error.kind()))
        }
    }
}

/// The three limits of the uploads place, read by the caller from its
/// settings keys and passed in, so this crate holds no setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaceLimits {
    /// The most bytes one file may hold.
    pub max_file_bytes: u64,
    /// The most bytes one session's place may hold, this file included.
    pub max_session_bytes: u64,
    /// The bytes that must stay free on the place's filesystem after it.
    pub min_free_bytes: u64,
}

/// Why [`write_into_place`] kept nothing.
#[derive(Debug)]
pub enum PlaceWriteError {
    /// Larger than one file may be (the contract's `too_large`).
    TooLarge,
    /// The session total or the filesystem's room would pass its limit (the
    /// contract's `place_full`).
    PlaceFull,
    /// The reader gave a different length than the one named; nothing kept.
    LengthMismatch {
        /// The length named.
        expected: u64,
        /// The bytes the reader gave, counting at most one past `expected`.
        written: u64,
    },
    /// The name or the place is not one this act takes: the reason.
    NotPrivate(String),
    /// The operating system refused, by kind (`AlreadyExists` for a name that
    /// stands); nothing kept.
    Io(io::ErrorKind),
}

/// Keep `len` bytes of `reader` as the new file `place/name`, by the rules in
/// this module's "place's one writer" section; answer the bytes kept.
/// `session_used` is the bytes the session's place holds already.
pub fn write_into_place(
    place: &Path,
    name: &str,
    reader: &mut impl Read,
    len: u64,
    session_used: u64,
    limits: &PlaceLimits,
) -> Result<u64, PlaceWriteError> {
    write_into_place_by(
        place,
        name,
        reader,
        len,
        session_used,
        limits,
        PlaceSystem {
            room_of: free_bytes,
            sync_folder: |folder: &Path| File::open(folder).and_then(|folder| folder.sync_all()),
        },
    )
}

/// The two system readings [`write_into_place`] makes: the room on the
/// place's filesystem and the folder's sync. A test passes its own, to give
/// an exact room or a sync that fails after the link.
struct PlaceSystem<R, S> {
    room_of: R,
    sync_folder: S,
}

/// [`write_into_place`] with its system readings passed in.
fn write_into_place_by<R, S>(
    place: &Path,
    name: &str,
    reader: &mut impl Read,
    len: u64,
    session_used: u64,
    limits: &PlaceLimits,
    system: PlaceSystem<R, S>,
) -> Result<u64, PlaceWriteError>
where
    R: FnOnce(&Path) -> io::Result<u64>,
    S: FnOnce(&Path) -> io::Result<()>,
{
    use std::os::unix::fs::OpenOptionsExt as _;

    if name.is_empty() || name.starts_with('.') || name.contains('/') || name.contains('\0') {
        return Err(PlaceWriteError::NotPrivate(format!(
            "{name:?} is not one plain file name"
        )));
    }
    if len > limits.max_file_bytes {
        return Err(PlaceWriteError::TooLarge);
    }
    if session_used.saturating_add(len) > limits.max_session_bytes {
        return Err(PlaceWriteError::PlaceFull);
    }
    check_folder(place, crate::local_socket::effective_uid(), true).map_err(
        |error| match error {
            BoundedWriteError::NotPrivate(reason) => PlaceWriteError::NotPrivate(reason),
            BoundedWriteError::Io(kind) => PlaceWriteError::Io(kind),
            BoundedWriteError::OverBound { .. } => PlaceWriteError::Io(io::ErrorKind::Other),
        },
    )?;
    let room = (system.room_of)(place).map_err(|error| PlaceWriteError::Io(error.kind()))?;
    if room < len.saturating_add(limits.min_free_bytes) {
        return Err(PlaceWriteError::PlaceFull);
    }
    let token = random_bytes::<8>().map_err(|error| PlaceWriteError::Io(error.kind()))?;
    let temp = place.join(format!(
        ".writing-{}",
        token
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|error| PlaceWriteError::Io(error.kind()))?;
    let copied = io::copy(&mut reader.by_ref().take(len.saturating_add(1)), &mut file)
        .and_then(|written| file.sync_all().map(|()| written));
    drop(file);
    let kept = match copied {
        Ok(written) if written == len => std::fs::hard_link(&temp, place.join(name))
            .map(|()| written)
            .map_err(|error| PlaceWriteError::Io(error.kind())),
        Ok(written) => Err(PlaceWriteError::LengthMismatch {
            expected: len,
            written,
        }),
        Err(error) => Err(PlaceWriteError::Io(error.kind())),
    };
    let _ = std::fs::remove_file(&temp);
    let written = kept?;
    if let Err(error) = (system.sync_folder)(place) {
        // The link stands but is not known to be durable: take it back, so
        // an error always means nothing was kept.
        let _ = std::fs::remove_file(place.join(name));
        return Err(PlaceWriteError::Io(error.kind()));
    }
    Ok(written)
}

/// `N` bytes from the system's random source (`/dev/urandom`).
pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The bytes free to an unprivileged writer on the filesystem that holds
/// `path`: `f_bavail` times `f_frsize`, saturating at `u64::MAX`, read from
/// `fstatvfs` on a descriptor opened with `O_NOFOLLOW`, so a link at `path`
/// is refused (the system's `ELOOP`), never followed. `path` may be a file or
/// a folder. A path that cannot be opened is the system's error.
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    // SAFETY: `stat` is plain data the call fills in full on success; the
    // descriptor is owned by `file`, which outlives the call.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstatvfs writes only into `stat`.
    let rc = unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(widened(stat.f_bavail).saturating_mul(widened(stat.f_frsize)))
}

/// A statvfs field as u64 on every platform (the field widths differ by
/// platform), saturating where a wider field could not fit.
fn widened<T: TryInto<u64>>(value: T) -> u64 {
    value.try_into().unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        ensure_private_dir, free_bytes, open_regular_nofollow, private_folder_verdict,
        random_bytes, write_bounded_new, write_into_place, write_into_place_by, BoundedWriteError,
        PlaceLimits, PlaceSystem, PlaceWriteError,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    /// A scratch folder for one test, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "hv-sys-fs-{}-{name}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("a scratch folder");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_regular_file_opens_with_the_device_and_inode_of_its_path() {
        use std::os::unix::fs::MetadataExt as _;

        let scratch = Scratch::new("regular");
        let path = scratch.0.join("record");
        fs::write(&path, b"one line\n").expect("a regular file");
        let fresh = fs::metadata(&path).expect("its metadata");
        let opened = open_regular_nofollow(&path)
            .map(|(_, dev, ino)| (dev, ino))
            .map_err(|error| error.to_string());
        assert_eq!(
            opened,
            Ok((fresh.dev(), fresh.ino())),
            "OBSERVED {opened:?}; EXPECTED the file opened with the device and inode a fresh metadata of its path reads"
        );
    }

    #[test]
    fn a_link_at_the_last_component_is_refused() {
        let scratch = Scratch::new("link");
        let target = scratch.0.join("target");
        fs::write(&target, b"one line\n").expect("a regular file");
        let link = scratch.0.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("a link");
        let opened = open_regular_nofollow(&link).map(|(_, dev, ino)| (dev, ino));
        assert!(
            opened.is_err(),
            "OBSERVED {opened:?}; EXPECTED a link at the last component refused"
        );
    }

    #[test]
    fn a_folder_is_refused() {
        let scratch = Scratch::new("folder");
        let opened = open_regular_nofollow(&scratch.0).map(|(_, dev, ino)| (dev, ino));
        assert!(
            opened.is_err(),
            "OBSERVED {opened:?}; EXPECTED a folder refused"
        );
    }

    #[test]
    fn a_fifo_is_refused_without_hanging() {
        let scratch = Scratch::new("fifo");
        let fifo = scratch.0.join("fifo");
        let made = crate::command::child_command("mkfifo")
            .arg(&fifo)
            .status()
            .expect("the mkfifo program");
        assert!(made.success(), "mkfifo did not make {}", fifo.display());
        let (send, receive) = mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let opened = open_regular_nofollow(&path).map(|(_, dev, ino)| (dev, ino));
            let _ = send.send(opened.is_err());
        });
        let answered = receive.recv_timeout(Duration::from_secs(10));
        assert_eq!(
            answered,
            Ok(true),
            "OBSERVED {answered:?} (a timeout means the open hung); EXPECTED a FIFO refused at once"
        );
    }

    // ---- staging (Reactor's conditions: each test has a plant that drops its bound) ----

    fn private(scratch: &Scratch) -> std::path::PathBuf {
        ensure_private_dir(&scratch.0, std::path::Path::new("uploads/s-1/.staging"))
            .expect("a private folder")
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
    }

    #[test]
    fn missing_folders_are_made_0700_and_the_path_is_answered() {
        let scratch = Scratch::new("ensure");
        let dir = private(&scratch);
        assert_eq!(dir, scratch.0.join("uploads/s-1/.staging"));
        for folder in ["uploads", "uploads/s-1", "uploads/s-1/.staging"] {
            assert_eq!(mode_of(&scratch.0.join(folder)), 0o700, "{folder}");
        }
        // A second call judges what is there and answers the same path.
        assert_eq!(private(&scratch), dir);
    }

    #[test]
    fn a_link_on_the_way_to_the_staging_folder_is_refused() {
        let scratch = Scratch::new("ensure-link");
        let elsewhere = scratch.0.join("elsewhere");
        fs::create_dir(&elsewhere).expect("a folder");
        std::os::unix::fs::symlink(&elsewhere, scratch.0.join("uploads")).expect("a link");
        let made = ensure_private_dir(&scratch.0, std::path::Path::new("uploads/s-1/.staging"));
        assert!(
            matches!(made, Err(BoundedWriteError::NotPrivate(ref reason)) if reason.contains("is a link")),
            "OBSERVED {made:?}; EXPECTED the link refused by name"
        );
        assert!(
            !elsewhere.join("s-1").exists(),
            "nothing made through the link"
        );
    }

    #[test]
    fn a_relative_path_that_climbs_or_is_absolute_is_refused() {
        let scratch = Scratch::new("ensure-rel");
        for rel in ["../out", "/abs", "a/../b", ""] {
            let made = ensure_private_dir(&scratch.0, std::path::Path::new(rel));
            assert!(
                matches!(made, Err(BoundedWriteError::NotPrivate(_))),
                "{rel:?}: {made:?}"
            );
        }
    }

    #[test]
    fn a_folder_writable_by_its_group_or_others_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        for loose in [0o770, 0o707] {
            let scratch = Scratch::new("loose");
            let dir = private(&scratch);
            fs::set_permissions(&dir, fs::Permissions::from_mode(loose)).expect("chmod");
            let written = write_bounded_new(&dir, "stage-a", &mut &b"x"[..], 10);
            assert!(
                matches!(written, Err(BoundedWriteError::NotPrivate(ref reason)) if reason.contains("writable by others")),
                "mode {loose:o}: OBSERVED {written:?}"
            );
            assert!(!dir.join("stage-a").exists());
        }
    }

    #[test]
    fn the_folder_verdict_refuses_a_foreign_owner_a_link_a_file_and_a_loose_mode() {
        let me = 1000;
        assert_eq!(
            private_folder_verdict(true, false, me, 0o40700, me, true),
            Ok(())
        );
        assert_eq!(
            private_folder_verdict(true, false, me, 0o40755, me, false),
            Ok(())
        );
        let refused = [
            (
                private_folder_verdict(true, false, 0, 0o40700, me, true),
                "belongs to uid 0",
            ),
            (
                private_folder_verdict(true, true, me, 0o40700, me, true),
                "is a link",
            ),
            (
                private_folder_verdict(false, false, me, 0o100600, me, true),
                "is not a folder",
            ),
            (
                private_folder_verdict(true, false, me, 0o40720, me, false),
                "writable by others",
            ),
            (
                private_folder_verdict(true, false, me, 0o40702, me, false),
                "writable by others",
            ),
            (
                private_folder_verdict(true, false, me, 0o40755, me, true),
                "not 700",
            ),
        ];
        for (verdict, words) in refused {
            assert!(
                matches!(&verdict, Err(reason) if reason.contains(words)),
                "{verdict:?} lacks {words:?}"
            );
        }
    }

    #[test]
    fn exactly_the_bound_is_written_whole_at_0600() {
        let scratch = Scratch::new("bound");
        let dir = private(&scratch);
        let written = write_bounded_new(&dir, "stage-a", &mut &b"12345"[..], 5);
        assert_eq!(written, Ok(5));
        assert_eq!(fs::read(dir.join("stage-a")).expect("the file"), b"12345");
        assert_eq!(mode_of(&dir.join("stage-a")), 0o600);
    }

    #[test]
    fn one_byte_over_the_bound_is_refused_and_leaves_no_file() {
        let scratch = Scratch::new("over");
        let dir = private(&scratch);
        let written = write_bounded_new(&dir, "stage-a", &mut &b"123456"[..], 5);
        assert_eq!(written, Err(BoundedWriteError::OverBound { bound: 5 }));
        assert!(
            !dir.join("stage-a").exists(),
            "OBSERVED a file left past the bound"
        );
    }

    /// A reader that gives three bytes and then fails.
    struct Breaks(usize);

    impl std::io::Read for Breaks {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "cut"));
            }
            let n = self.0.min(buf.len());
            buf[..n].fill(b'x');
            self.0 -= n;
            Ok(n)
        }
    }

    #[test]
    fn a_reader_that_fails_part_way_leaves_no_file() {
        let scratch = Scratch::new("breaks");
        let dir = private(&scratch);
        let written = write_bounded_new(&dir, "stage-a", &mut Breaks(3), 100);
        assert_eq!(
            written,
            Err(BoundedWriteError::Io(std::io::ErrorKind::BrokenPipe))
        );
        assert!(
            !dir.join("stage-a").exists(),
            "OBSERVED a partial file left"
        );
    }

    #[test]
    fn an_existing_name_is_refused_and_left_untouched() {
        let scratch = Scratch::new("exists");
        let dir = private(&scratch);
        fs::write(dir.join("stage-a"), b"first").expect("a file");
        let written = write_bounded_new(&dir, "stage-a", &mut &b"second"[..], 100);
        assert_eq!(
            written,
            Err(BoundedWriteError::Io(std::io::ErrorKind::AlreadyExists))
        );
        assert_eq!(fs::read(dir.join("stage-a")).expect("the file"), b"first");
    }

    #[test]
    fn a_link_at_the_name_is_refused_and_its_target_untouched() {
        let scratch = Scratch::new("name-link");
        let dir = private(&scratch);
        let target = scratch.0.join("target");
        fs::write(&target, b"keep").expect("a file");
        std::os::unix::fs::symlink(&target, dir.join("stage-a")).expect("a link");
        let written = write_bounded_new(&dir, "stage-a", &mut &b"over"[..], 100);
        assert!(written.is_err(), "OBSERVED {written:?}");
        assert_eq!(fs::read(&target).expect("the target"), b"keep");
    }

    #[test]
    fn a_name_that_is_not_one_component_is_refused() {
        let scratch = Scratch::new("names");
        let dir = private(&scratch);
        for name in ["", ".", "..", "a/b", "../x"] {
            let written = write_bounded_new(&dir, name, &mut &b"x"[..], 10);
            assert!(
                matches!(written, Err(BoundedWriteError::NotPrivate(_))),
                "{name:?}: {written:?}"
            );
        }
    }

    #[test]
    fn random_bytes_fill_the_array_and_two_reads_differ() {
        let first = random_bytes::<16>().expect("random bytes");
        let second = random_bytes::<16>().expect("random bytes");
        assert_ne!(
            first, second,
            "two 16-byte reads that agree mean the source is not random"
        );
    }

    /// Row 5c-18's one room reading: a folder and a file in it answer the
    /// room on their filesystem; a link at the path is refused (ELOOP), never
    /// followed; a missing path is the system's error.
    #[test]
    fn free_bytes_reads_the_room_of_a_path_and_follows_no_link() {
        let scratch = Scratch::new("room");
        let file = scratch.0.join("a-file");
        fs::write(&file, b"bytes").expect("a file");
        let folder_room = free_bytes(&scratch.0).expect("the folder's room");
        let file_room = free_bytes(&file).expect("the file's room");
        assert!(
            folder_room > 0,
            "OBSERVED no room on a writable scratch folder"
        );
        assert!(file_room > 0, "OBSERVED no room read through a file");

        let link = scratch.0.join("a-link");
        std::os::unix::fs::symlink(&scratch.0, &link).expect("a link");
        let refused = free_bytes(&link).expect_err("OBSERVED a link followed");
        assert_eq!(
            refused.raw_os_error(),
            Some(libc::ELOOP),
            "OBSERVED {refused:?}; EXPECTED the link refused by O_NOFOLLOW"
        );

        let missing = free_bytes(&scratch.0.join("missing")).expect_err("a missing path");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    }

    /// A private place for the writer's tests: the scratch folder made 0700.
    fn place(name: &str) -> Scratch {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = Scratch::new(name);
        fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700)).expect("0700");
        scratch
    }

    const ROOMY: PlaceLimits = PlaceLimits {
        max_file_bytes: 1024,
        max_session_bytes: 4096,
        min_free_bytes: 0,
    };

    /// Every name in `dir`, sorted: the place holds nothing but what the
    /// writer kept, and no temp is left behind.
    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("the place")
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

    /// The writer keeps exactly the bytes named, as a new 0600 file with no
    /// exec bit, and leaves no temp.
    #[test]
    fn the_place_writer_keeps_a_new_private_file_and_leaves_no_temp() {
        use std::os::unix::fs::PermissionsExt as _;
        let place = place("keep");
        let kept = write_into_place(&place.0, "a1-photo.png", &mut &b"bytes"[..], 5, 0, &ROOMY)
            .expect("kept");
        assert_eq!(kept, 5);
        assert_eq!(
            fs::read(place.0.join("a1-photo.png")).expect("the copy"),
            b"bytes"
        );
        let mode = fs::metadata(place.0.join("a1-photo.png"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "OBSERVED mode {:o}", mode & 0o777);
        assert_eq!(
            names(&place.0),
            ["a1-photo.png"],
            "OBSERVED a temp left behind"
        );
    }

    /// Every limit refuses BEFORE any byte: nothing stands in the place.
    #[test]
    fn the_place_writer_refuses_every_limit_before_any_byte() {
        let place = place("limits");
        let over = write_into_place(&place.0, "big", &mut &b"x"[..], 2048, 0, &ROOMY);
        assert!(matches!(over, Err(PlaceWriteError::TooLarge)), "{over:?}");
        let full = write_into_place(&place.0, "more", &mut &b"x"[..], 10, 4090, &ROOMY);
        assert!(matches!(full, Err(PlaceWriteError::PlaceFull)), "{full:?}");
        let no_room = PlaceLimits {
            min_free_bytes: u64::MAX,
            ..ROOMY
        };
        let room = write_into_place(&place.0, "room", &mut &b"x"[..], 1, 0, &no_room);
        assert!(matches!(room, Err(PlaceWriteError::PlaceFull)), "{room:?}");
        assert!(
            names(&place.0).is_empty(),
            "OBSERVED bytes written before a refusal"
        );
    }

    /// A link never overwrites: a name that stands, as a file or a link, is
    /// refused and left as it was.
    #[test]
    fn the_place_writer_never_overwrites_a_name_that_stands() {
        let place = place("overwrite");
        fs::write(place.0.join("taken"), b"first").expect("a file");
        let again = write_into_place(&place.0, "taken", &mut &b"second"[..], 6, 0, &ROOMY);
        assert!(
            matches!(
                again,
                Err(PlaceWriteError::Io(std::io::ErrorKind::AlreadyExists))
            ),
            "{again:?}"
        );
        assert_eq!(fs::read(place.0.join("taken")).expect("the file"), b"first");

        let target = place.0.join("target");
        fs::write(&target, b"untouched").expect("a target");
        std::os::unix::fs::symlink(&target, place.0.join("linked")).expect("a link");
        let through = write_into_place(&place.0, "linked", &mut &b"zz"[..], 2, 0, &ROOMY);
        assert!(
            through.is_err(),
            "OBSERVED a write through a link: {through:?}"
        );
        assert_eq!(fs::read(&target).expect("the target"), b"untouched");
        assert_eq!(
            names(&place.0),
            ["linked", "taken", "target"],
            "OBSERVED a temp left"
        );
    }

    /// A reader shorter or longer than the length named keeps nothing.
    #[test]
    fn the_place_writer_keeps_nothing_when_the_length_differs() {
        let place = place("length");
        let short = write_into_place(&place.0, "short", &mut &b"abc"[..], 5, 0, &ROOMY);
        assert!(
            matches!(
                short,
                Err(PlaceWriteError::LengthMismatch {
                    expected: 5,
                    written: 3
                })
            ),
            "{short:?}"
        );
        let long = write_into_place(&place.0, "long", &mut &b"abcdefg"[..], 5, 0, &ROOMY);
        assert!(
            matches!(
                long,
                Err(PlaceWriteError::LengthMismatch {
                    expected: 5,
                    written: 6
                })
            ),
            "{long:?}"
        );
        assert!(names(&place.0).is_empty(), "OBSERVED a file or temp kept");
    }

    /// A name that is not one plain product name, and a place that is not
    /// this user's exactly-0700 folder, are refused before any byte.
    #[test]
    fn the_place_writer_refuses_a_bad_name_and_a_place_that_is_not_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let place = place("names");
        for bad in ["", ".staging", ".hidden", "a/b", "nul\0x"] {
            let refused = write_into_place(&place.0, bad, &mut &b"x"[..], 1, 0, &ROOMY);
            assert!(
                matches!(refused, Err(PlaceWriteError::NotPrivate(_))),
                "{bad:?}: {refused:?}"
            );
        }
        fs::set_permissions(&place.0, fs::Permissions::from_mode(0o755)).expect("0755");
        let open = write_into_place(&place.0, "fine", &mut &b"x"[..], 1, 0, &ROOMY);
        assert!(
            matches!(open, Err(PlaceWriteError::NotPrivate(_))),
            "{open:?}"
        );
        assert!(names(&place.0).is_empty());
    }

    /// Each limit keeps its boundary (hypervibe-service's place::rules::admit
    /// words): a file of exactly the per-file limit, a session total of
    /// exactly its limit, and a room of exactly the minimum free plus the
    /// length are kept; one byte past each refuses.
    #[test]
    fn the_place_writer_keeps_each_limit_exactly_at_its_boundary() {
        let place = place("bounds");
        let whole = vec![b'f'; 1024];
        let at_file = write_into_place(&place.0, "at-file", &mut &whole[..], 1024, 0, &ROOMY);
        assert!(matches!(at_file, Ok(1024)), "OBSERVED {at_file:?}");
        let at_session = write_into_place(&place.0, "at-session", &mut &b"xy"[..], 2, 4094, &ROOMY);
        assert!(matches!(at_session, Ok(2)), "OBSERVED {at_session:?}");
        let past_session = write_into_place(&place.0, "past", &mut &b"xyz"[..], 3, 4094, &ROOMY);
        assert!(
            matches!(past_session, Err(PlaceWriteError::PlaceFull)),
            "{past_session:?}"
        );

        let limits = PlaceLimits {
            min_free_bytes: 100,
            ..ROOMY
        };
        let exact_room = |_: &std::path::Path| Ok(103);
        let sync = |_: &std::path::Path| Ok(());
        let at_room = write_into_place_by(
            &place.0,
            "at-room",
            &mut &b"abc"[..],
            3,
            0,
            &limits,
            PlaceSystem {
                room_of: exact_room,
                sync_folder: sync,
            },
        );
        assert!(matches!(at_room, Ok(3)), "OBSERVED {at_room:?}");
        let short_room = write_into_place_by(
            &place.0,
            "short-room",
            &mut &b"abcd"[..],
            4,
            0,
            &limits,
            PlaceSystem {
                room_of: exact_room,
                sync_folder: sync,
            },
        );
        assert!(
            matches!(short_room, Err(PlaceWriteError::PlaceFull)),
            "{short_room:?}"
        );
        assert_eq!(names(&place.0), ["at-file", "at-room", "at-session"]);
    }

    /// hypervibe-service's defect: a folder sync that fails after the link
    /// answers an error AND keeps nothing, so the caller's session total
    /// stays right and a retry under the same name is not refused.
    #[test]
    fn a_folder_sync_that_fails_after_the_link_keeps_nothing() {
        let place = place("sync");
        let failed = write_into_place_by(
            &place.0,
            "doc.txt",
            &mut &b"words"[..],
            5,
            0,
            &ROOMY,
            PlaceSystem {
                room_of: |_: &std::path::Path| Ok(u64::MAX),
                sync_folder: |_: &std::path::Path| Err(std::io::Error::other("sync refused")),
            },
        );
        assert!(
            matches!(failed, Err(PlaceWriteError::Io(std::io::ErrorKind::Other))),
            "{failed:?}"
        );
        assert!(
            names(&place.0).is_empty(),
            "OBSERVED a name kept after an error: {:?}",
            names(&place.0)
        );
        let retry = write_into_place(&place.0, "doc.txt", &mut &b"words"[..], 5, 0, &ROOMY);
        assert!(
            matches!(retry, Ok(5)),
            "OBSERVED the retry refused: {retry:?}"
        );
    }
}
