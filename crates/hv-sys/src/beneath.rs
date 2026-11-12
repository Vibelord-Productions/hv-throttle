//! Descriptor-based path resolution under an open root directory on Linux.
//!
//! `openat2(2)` prevents escape through symlinks, `..`, and magic links.
//! [`Links::Beneath`] follows relative symlinks only within the root.
//! Absolute symlink targets are refused, even when they name files inside it.
//! [`Links::Refuse`] refuses every symlink encountered during resolution.
//! On `ENOSYS` (including kernels before Linux 5.6), resolution uses a fallback.
//! On an uncached `EPERM`, a probe opens `.` under the same root without resolution flags.
//! If the probe returns `EPERM` or `ENOSYS`, a seccomp profile or missing syscall
//! makes `openat2` unavailable. Other probe results preserve the original error.
//! A process-wide atomic caches availability. Initial probes are serialized;
//! an unavailable result skips all later `openat2` calls and probes.
//! An available result preserves later `EPERM` errors without another probe.
//! The fallback opens each component separately. It refuses every symlink and
//! every `..` component.
//! The fallback is stricter about paths, but cannot detect concurrent directory
//! moves outside the root. Callers must prevent such moves when the fallback can run.
//!
//! These operations do not make a tree snapshot or prevent later changes.
//! They permit mount traversal and do not prevent hard links to outside files.
//! Callers such as the Pages store must check [`Facts::nlink`] for every regular
//! file and reject every entry that is neither a regular file nor a directory.
//! Directory link counts are not a count of outside aliases.
//!
//! The open functions return `O_PATH` descriptors, which cannot read file data.
//! [`reopen_read`] reads regular files and returns [`ReopenError`] on failure:
//! `NotRegular`, `Unreadable`, `IdentityMismatch`, `ProcUnavailable`, and `Io`.
//! It verifies procfs and the reopened file's device and inode while retaining
//! the original descriptor.
//! Linux `openat(fd, "", O_RDONLY)` does not support reopening by an empty path.
//! [`read_dir_names`] reopens a directory only to enumerate names.
//! Names can change before a caller opens them.

use std::ffi::{CStr, CString, OsString};
use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

const UNKNOWN: u8 = 0;
const AVAILABLE: u8 = 1;
const UNAVAILABLE: u8 = 2;
static OPENAT2_STATE: AtomicU8 = AtomicU8::new(UNKNOWN);
static OPENAT2_PROBE: Mutex<()> = Mutex::new(());

/// How resolution treats symlinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Links {
    /// Follow symlinks only beneath the root. Always refuse magic links.
    Beneath,
    /// Refuse every symlink, including links in intermediate components.
    Refuse,
}

/// The kind of object referenced by a descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symlink itself, rather than its target.
    Symlink,
    /// Any other object, including a socket, FIFO, or device.
    Other,
}

/// Why `reopen_read` refused or failed.
#[derive(Debug)]
pub enum ReopenError {
    /// The descriptor is not a regular file; carries its kind.
    NotRegular(Kind),
    /// The reopen was refused with EACCES or EPERM: the file is not readable by this process.
    Unreadable(io::Error),
    /// The reopened descriptor is not the inode the caller opened (device or inode differs).
    IdentityMismatch,
    /// `/proc/self/fd` is missing or is not procfs.
    ProcUnavailable,
    /// Any other I/O failure, unchanged.
    Io(io::Error),
}

impl ReopenError {
    /// Return the corresponding I/O error kind.
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::NotRegular(_) => io::ErrorKind::InvalidInput,
            Self::Unreadable(_) | Self::IdentityMismatch => io::ErrorKind::PermissionDenied,
            Self::ProcUnavailable => io::ErrorKind::Unsupported,
            Self::Io(error) => error.kind(),
        }
    }
}

impl fmt::Display for ReopenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegular(kind) => write!(f, "not a regular file ({kind:?})"),
            Self::Unreadable(error) | Self::Io(error) => fmt::Display::fmt(error, f),
            Self::IdentityMismatch => f.write_str("reopened file has a different device or inode"),
            Self::ProcUnavailable => f.write_str("/proc is not mounted as procfs"),
        }
    }
}

impl std::error::Error for ReopenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable(error) | Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ReopenError> for io::Error {
    fn from(error: ReopenError) -> Self {
        match error {
            ReopenError::Unreadable(error) | ReopenError::Io(error) => error,
            error => Self::new(error.kind(), error),
        }
    }
}

/// Metadata from one `fstat(2)` call. These values can change afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The object's kind.
    pub kind: Kind,
    /// The number of hard links to the object.
    pub nlink: u64,
    /// The size in bytes.
    pub size: u64,
    /// The device identifier.
    pub dev: u64,
    /// The inode number on that device.
    pub ino: u64,
}

/// Open a root directory with `O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW`.
///
/// The final component cannot be a symlink. Earlier components may be symlinks.
/// Trailing slashes do not bypass the final-component check.
pub fn open_root(path: &Path) -> io::Result<OwnedFd> {
    let mut bytes = path.as_os_str().as_bytes();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    open_at(
        libc::AT_FDCWD,
        &cstring(bytes)?,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
    )
}

/// Open a nonempty relative path beneath `root` with `O_PATH | O_CLOEXEC`.
///
/// Escapes and refused links return [`io::ErrorKind::PermissionDenied`].
/// An unavailable syscall selects the stricter fallback in the module docs.
/// Other failures, including uncertain resolution during a rename, remain errors.
pub fn open_beneath(root: BorrowedFd<'_>, relative: &Path, links: Links) -> io::Result<OwnedFd> {
    let path = relative_path(relative)?;
    if OPENAT2_STATE.load(Ordering::Relaxed) == UNAVAILABLE {
        return fallback_walk(root, relative);
    }
    // SAFETY: open_how contains only integer fields, for which zero is valid.
    // Zeroing also leaves any future extension fields disabled.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS;
    if links == Links::Refuse {
        how.resolve |= libc::RESOLVE_NO_SYMLINKS;
    }
    match open_at2(root, &path, &how) {
        Ok(fd) => Ok(fd),
        Err(error) => {
            if cached_openat2_unavailable(error.raw_os_error().unwrap_or(0), || {
                how.resolve = 0;
                // Dropping the successful probe closes its descriptor.
                open_at2(root, &cstring(b".")?, &how).map(drop)
            }) {
                return fallback_walk(root, relative);
            }
            Err(resolution_error(error))
        }
    }
}

fn openat2_unavailable(first: i32, probe: impl FnOnce() -> io::Result<()>) -> bool {
    match first {
        libc::ENOSYS => true,
        libc::EPERM => matches!(
            probe().err().and_then(|error| error.raw_os_error()),
            Some(libc::EPERM) | Some(libc::ENOSYS)
        ),
        _ => false,
    }
}

fn cached_openat2_unavailable(first: i32, probe: impl FnOnce() -> io::Result<()>) -> bool {
    if first == libc::ENOSYS {
        OPENAT2_STATE.store(UNAVAILABLE, Ordering::Relaxed);
        return true;
    }
    if first != libc::EPERM {
        return false;
    }
    // Serialize initial probes. The atomic holds all state, so poison recovery
    // cannot expose a partially updated value.
    let _guard = OPENAT2_PROBE
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    match OPENAT2_STATE.load(Ordering::Relaxed) {
        UNAVAILABLE => true,
        AVAILABLE => false,
        _ => {
            let state = if openat2_unavailable(first, probe) {
                UNAVAILABLE
            } else {
                AVAILABLE
            };
            // A concurrent ENOSYS must remain unavailable even if this probe succeeds.
            let _ = OPENAT2_STATE.compare_exchange(
                UNKNOWN,
                state,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            OPENAT2_STATE.load(Ordering::Relaxed) == UNAVAILABLE
        }
    }
}

fn open_at2(root: BorrowedFd<'_>, path: &CStr, how: &libc::open_how) -> io::Result<OwnedFd> {
    // SAFETY: root remains borrowed, path is NUL-terminated, and how is an
    // initialized open_how with the exact byte size supplied to the syscall.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if raw == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat2 returns a fresh descriptor, representable as
    // c_int. No other owner has received it, and ownership transfers here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

/// Read object metadata through its descriptor, without resolving another path.
pub fn facts(fd: BorrowedFd<'_>) -> io::Result<Facts> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat points to writable, aligned storage for one libc::stat.
    // fstat borrows the live descriptor and initializes the storage on success.
    cvt(unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) })?;
    // SAFETY: the successful fstat call initialized every stat field we read.
    let stat = unsafe { stat.assume_init() };
    let kind = match stat.st_mode & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Directory,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    };
    // Linux stat field widths vary by target. Keep the public fields at u64.
    #[allow(clippy::unnecessary_cast)]
    let facts = Facts {
        kind,
        nlink: stat.st_nlink as u64,
        size: u64::try_from(stat.st_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative file size"))?,
        dev: stat.st_dev as u64,
        ino: stat.st_ino as u64,
    };
    Ok(facts)
}

/// Reopen a regular file descriptor for reading through verified procfs.
///
/// Other kinds return [`ReopenError::NotRegular`]. Missing procfs returns
/// [`ReopenError::ProcUnavailable`]. Refused read access returns
/// [`ReopenError::Unreadable`]. A changed device or inode returns
/// [`ReopenError::IdentityMismatch`]. Other I/O failures return [`ReopenError::Io`].
/// File contents can still change.
pub fn reopen_read(fd: BorrowedFd<'_>) -> Result<std::fs::File, ReopenError> {
    reopen_read_with_facts(fd, facts(fd).map_err(ReopenError::Io)?)
}

fn reopen_read_with_facts(
    fd: BorrowedFd<'_>,
    expected: Facts,
) -> Result<std::fs::File, ReopenError> {
    if expected.kind != Kind::File {
        return Err(ReopenError::NotRegular(expected.kind));
    }
    let proc_dir = open_at(
        libc::AT_FDCWD,
        &cstring(b"/proc/self/fd").map_err(ReopenError::Io)?,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .map_err(|error| match error.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::ENOTDIR) => ReopenError::ProcUnavailable,
        _ => ReopenError::Io(error),
    })?;
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: proc_dir is live, and stat points to writable, aligned storage
    // for one libc::statfs. A successful fstatfs initializes that storage.
    cvt(unsafe { libc::fstatfs(proc_dir.as_raw_fd(), stat.as_mut_ptr()) })
        .map_err(ReopenError::Io)?;
    // SAFETY: the successful fstatfs call initialized the whole statfs, so
    // assume_init reads initialized storage.
    if unsafe { stat.assume_init() }.f_type != libc::PROC_SUPER_MAGIC {
        return Err(ReopenError::ProcUnavailable);
    }
    // Follow the procfs magic link to the borrowed file, not its former path.
    // O_NOFOLLOW would refuse the magic link itself.
    let readable = open_at(
        proc_dir.as_raw_fd(),
        &cstring(fd.as_raw_fd().to_string().as_bytes()).map_err(ReopenError::Io)?,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOCTTY,
    )
    .map_err(|error| match error.raw_os_error() {
        Some(libc::EACCES) | Some(libc::EPERM) => ReopenError::Unreadable(error),
        _ => ReopenError::Io(error),
    })?;
    let actual = facts(readable.as_fd()).map_err(ReopenError::Io)?;
    if actual.dev != expected.dev || actual.ino != expected.ino {
        return Err(ReopenError::IdentityMismatch);
    }
    Ok(std::fs::File::from(readable))
}

/// List sorted entry names without `.` or `..`, preserving non-UTF-8 names.
///
/// This opens an independent directory stream, so repeated calls start fresh.
/// It does not follow entries or enforce a file-kind or hard-link policy.
pub fn read_dir_names(dir: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
    let fd = open_at(
        dir.as_raw_fd(),
        &cstring(b".")?,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )?;
    // SAFETY: fd is a live, readable directory descriptor. fdopendir takes
    // ownership only on success; fd remains owned here if the call fails.
    let raw = unsafe { libc::fdopendir(fd.as_raw_fd()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = fd.into_raw_fd();
    let stream = DirectoryStream(raw);
    let mut names = Vec::new();
    loop {
        // SAFETY: __errno_location returns this thread's live errno storage.
        // Clearing it distinguishes readdir's end of stream from an error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: stream owns a valid DIR and is used only by this call.
        // The returned entry remains valid until the next readdir or closedir.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error);
            }
            break;
        }
        // SAFETY: readdir returned a live dirent with a NUL-terminated d_name.
        // We copy its bytes before the next readdir or closedir call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name.to_vec()));
        }
    }
    names.sort();
    Ok(names)
}

struct DirectoryStream(*mut libc::DIR);

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        // SAFETY: this wrapper exclusively owns the successful fdopendir
        // result. closedir releases the stream and its descriptor exactly once.
        unsafe { libc::closedir(self.0) };
    }
}

fn fallback_walk(root: BorrowedFd<'_>, relative: &Path) -> io::Result<OwnedFd> {
    let path = relative_path(relative)?;
    let bytes = path.as_bytes();
    if bytes.split(|byte| *byte == b'/').any(|part| part == b"..") {
        return Err(denied("path escape refused: fallback does not permit '..'"));
    }
    let mut current = root.try_clone_to_owned()?;
    // Split bytes instead of Path::components to preserve a final `.`.
    // In particular, `file/.` must fail rather than open the regular file.
    for part in bytes.split(|byte| *byte == b'/').filter(|p| !p.is_empty()) {
        let next = open_at(
            current.as_raw_fd(),
            &cstring(part)?,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(resolution_error)?;
        if facts(next.as_fd())?.kind == Kind::Symlink {
            return Err(denied(
                "symlink escape refused: fallback does not follow links",
            ));
        }
        current = next;
    }
    if bytes.last() == Some(&b'/') && facts(current.as_fd())?.kind != Kind::Directory {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    Ok(current)
}

fn open_at(dir: RawFd, path: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: path is NUL-terminated and remains live through openat. Callers
    // supply no creation flags, so no mode argument is needed. dir is borrowed.
    let raw = cvt(unsafe { libc::openat(dir, path.as_ptr(), flags) })?;
    // SAFETY: successful openat returned a fresh descriptor with no owner.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn relative_path(relative: &Path) -> io::Result<CString> {
    if relative.is_absolute() {
        return Err(denied(
            "path escape refused: an absolute path is outside the root",
        ));
    }
    if relative.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty relative path",
        ));
    }
    cstring(relative.as_os_str().as_bytes())
}

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn resolution_error(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(libc::EXDEV) => denied("path escape refused: resolution left the root"),
        Some(libc::ELOOP) => denied("symlink escape refused: a link is forbidden or loops"),
        _ => error,
    }
}

fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "hv-sys-beneath-{}-{nonce}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let tree = Self(path);
            fs::create_dir_all(tree.0.join("home/nested/deep")).unwrap();
            fs::write(tree.0.join("home/file"), b"hello").unwrap();
            fs::write(tree.0.join("outside"), b"outside").unwrap();
            symlink("file", tree.0.join("home/inside-link")).unwrap();
            symlink("nested", tree.0.join("home/dir-link")).unwrap();
            symlink("../outside", tree.0.join("home/outside-link")).unwrap();
            symlink(&tree.0, tree.0.join("home/outside-dir")).unwrap();
            tree
        }

        fn root(&self) -> OwnedFd {
            open_root(&self.0.join("home")).unwrap()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn assert_denied(result: io::Result<OwnedFd>) {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("escape"), "{error}");
    }

    fn common_cases(open: impl Fn(&Path) -> io::Result<OwnedFd>, tree: &Tree) {
        for (path, kind) in [("file", Kind::File), ("nested/deep", Kind::Directory)] {
            let fd = open(Path::new(path)).unwrap();
            assert_eq!(facts(fd.as_fd()).unwrap().kind, kind);
        }
        for path in [
            "../outside",
            "nested/../../outside",
            "outside-link",
            "outside-dir/outside",
        ] {
            assert_denied(open(Path::new(path)));
        }
        assert_denied(open(&tree.0.join("home/file")));
        for path in ["", "file\0suffix"] {
            assert_eq!(
                open(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for path in ["file/", "file/."] {
            assert_eq!(
                open(Path::new(path)).unwrap_err().raw_os_error(),
                Some(libc::ENOTDIR)
            );
        }
        assert_eq!(
            facts(open(Path::new(".")).unwrap().as_fd()).unwrap().kind,
            Kind::Directory
        );
    }

    #[test]
    fn openat2_availability_uses_only_the_required_probe() {
        for (first, probe_errno, unavailable, probes) in [
            (libc::EPERM, Some(libc::EPERM), true, 1),
            (libc::EPERM, Some(libc::ENOSYS), true, 1),
            (libc::EPERM, None, false, 1),
            (libc::EPERM, Some(libc::EACCES), false, 1),
            (libc::ENOSYS, None, true, 0),
            (libc::EACCES, Some(libc::EPERM), false, 0),
        ] {
            let calls = Cell::new(0);
            let result = openat2_unavailable(first, || {
                calls.set(calls.get() + 1);
                match probe_errno {
                    Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                    None => Ok(()),
                }
            });
            assert_eq!(result, unavailable, "first={first}, probe={probe_errno:?}");
            assert_eq!(calls.get(), probes);
            if !result {
                let error = resolution_error(io::Error::from_raw_os_error(first));
                assert_eq!(error.raw_os_error(), Some(first));
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
        }
    }

    #[test]
    fn reopen_read_reads_the_opened_file_even_after_path_replacement() {
        let tree = Tree::new();
        let root = tree.root();
        let fd = open_beneath(root.as_fd(), Path::new("file"), Links::Refuse).unwrap();
        let mut bytes = Vec::new();
        reopen_read(fd.as_fd())
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"hello");

        fs::remove_file(tree.0.join("home/file")).unwrap();
        fs::write(tree.0.join("home/file"), b"replacement").unwrap();
        bytes.clear();
        reopen_read(fd.as_fd())
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn reopen_read_refuses_directories_and_symlink_descriptors() {
        let tree = Tree::new();
        let root = tree.root();
        let link = open_at(
            root.as_raw_fd(),
            &cstring(b"inside-link").unwrap(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .unwrap();
        for (fd, kind) in [
            (root.as_fd(), Kind::Directory),
            (link.as_fd(), Kind::Symlink),
        ] {
            assert_eq!(facts(fd).unwrap().kind, kind);
            let error = reopen_read(fd).unwrap_err();
            assert!(matches!(error, ReopenError::NotRegular(actual) if actual == kind));
        }
    }

    #[test]
    fn reopen_read_refuses_a_different_device_or_inode() {
        let tree = Tree::new();
        let root = tree.root();
        let fd = open_beneath(root.as_fd(), Path::new("file"), Links::Refuse).unwrap();
        let expected = facts(fd.as_fd()).unwrap();
        for wrong in [
            Facts {
                dev: expected.dev ^ 1,
                ..expected
            },
            Facts {
                ino: expected.ino ^ 1,
                ..expected
            },
        ] {
            assert!(matches!(
                reopen_read_with_facts(fd.as_fd(), wrong),
                Err(ReopenError::IdentityMismatch)
            ));
        }
    }

    #[test]
    fn reopen_read_refuses_an_unreadable_file() {
        let tree = Tree::new();
        let root = tree.root();
        fs::set_permissions(tree.0.join("home/file"), fs::Permissions::from_mode(0o000)).unwrap();
        let fd = open_beneath(root.as_fd(), Path::new("file"), Links::Refuse).unwrap();
        // SAFETY: geteuid reads the effective user ID and has no preconditions.
        let effective_uid = unsafe { libc::geteuid() };
        if effective_uid == 0 {
            eprintln!(
                "skipping the unreadable assertion: effective UID is 0, so root bypasses mode bits"
            );
        } else {
            match reopen_read(fd.as_fd()).unwrap_err() {
                ReopenError::Unreadable(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
                }
                error => panic!("expected Unreadable, got {error:?}"),
            }
        }
    }

    #[test]
    fn reopen_errors_preserve_kinds_messages_and_sources() {
        for (error, kind, message, errno) in [
            (
                ReopenError::NotRegular(Kind::Directory),
                io::ErrorKind::InvalidInput,
                "not a regular file (Directory)".to_owned(),
                None,
            ),
            (
                ReopenError::Unreadable(io::Error::from_raw_os_error(libc::EACCES)),
                io::ErrorKind::PermissionDenied,
                io::Error::from_raw_os_error(libc::EACCES).to_string(),
                Some(libc::EACCES),
            ),
            (
                ReopenError::Unreadable(io::Error::from_raw_os_error(libc::EPERM)),
                io::ErrorKind::PermissionDenied,
                io::Error::from_raw_os_error(libc::EPERM).to_string(),
                Some(libc::EPERM),
            ),
            (
                ReopenError::IdentityMismatch,
                io::ErrorKind::PermissionDenied,
                "reopened file has a different device or inode".to_owned(),
                None,
            ),
            (
                ReopenError::ProcUnavailable,
                io::ErrorKind::Unsupported,
                "/proc is not mounted as procfs".to_owned(),
                None,
            ),
            (
                ReopenError::Io(io::Error::from_raw_os_error(libc::EIO)),
                // std decodes EIO to an unnameable kind; compare with its own.
                io::Error::from_raw_os_error(libc::EIO).kind(),
                io::Error::from_raw_os_error(libc::EIO).to_string(),
                Some(libc::EIO),
            ),
        ] {
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), message);
            let source = std::error::Error::source(&error);
            if let Some(errno) = errno {
                assert_eq!(
                    source
                        .unwrap()
                        .downcast_ref::<io::Error>()
                        .unwrap()
                        .raw_os_error(),
                    Some(errno)
                );
            } else {
                assert!(source.is_none());
            }
            let converted = io::Error::from(error);
            assert_eq!(converted.kind(), kind);
            assert_eq!(converted.to_string(), message);
            assert_eq!(converted.raw_os_error(), errno);
        }
    }

    #[test]
    fn openat2_resolves_beneath_and_refuses_escapes() {
        let tree = Tree::new();
        let root = tree.root();
        for links in [Links::Beneath, Links::Refuse] {
            common_cases(|path| open_beneath(root.as_fd(), path, links), &tree);
        }
    }

    #[test]
    fn link_policy_applies_to_final_and_intermediate_components() {
        let tree = Tree::new();
        let root = tree.root();
        for (path, kind) in [
            ("inside-link", Kind::File),
            ("dir-link/deep", Kind::Directory),
        ] {
            let fd = open_beneath(root.as_fd(), Path::new(path), Links::Beneath).unwrap();
            assert_eq!(facts(fd.as_fd()).unwrap().kind, kind);
            assert_denied(open_beneath(root.as_fd(), Path::new(path), Links::Refuse));
        }
        // A parent component that stays inside the root is permitted by openat2.
        let fd = open_beneath(root.as_fd(), Path::new("nested/../file"), Links::Beneath).unwrap();
        assert_eq!(facts(fd.as_fd()).unwrap().kind, Kind::File);
    }

    #[test]
    fn enosys_walker_refuses_all_links_and_parent_components() {
        let tree = Tree::new();
        let root = tree.root();
        common_cases(|path| fallback_walk(root.as_fd(), path), &tree);
        for path in [
            "inside-link",
            "inside-link/",
            "dir-link/deep",
            "nested/../file",
        ] {
            assert_denied(fallback_walk(root.as_fd(), Path::new(path)));
        }
    }

    #[test]
    fn root_refuses_a_final_symlink_even_with_a_trailing_slash() {
        let tree = Tree::new();
        for path in ["home/dir-link", "home/dir-link/"] {
            assert!(open_root(&tree.0.join(path)).is_err());
        }
        assert!(open_root(&tree.0.join("home/file")).is_err());
        assert!(open_root(&tree.0.join("home/")).is_ok());
    }

    #[test]
    fn facts_report_size_links_and_identity_without_admission_policy() {
        let tree = Tree::new();
        fs::hard_link(tree.0.join("home/file"), tree.0.join("outside-hard-link")).unwrap();
        let root = tree.root();
        for fd in [
            open_beneath(root.as_fd(), Path::new("file"), Links::Beneath).unwrap(),
            fallback_walk(root.as_fd(), Path::new("file")).unwrap(),
        ] {
            let got = facts(fd.as_fd()).unwrap();
            let expected = fs::metadata(tree.0.join("home/file")).unwrap();
            assert_eq!(got.kind, Kind::File);
            assert_eq!(got.size, 5);
            assert_eq!(got.nlink, 2);
            assert_eq!(got.dev, expected.dev());
            assert_eq!(got.ino, expected.ino());
        }
        let link = open_at(
            root.as_raw_fd(),
            &cstring(b"inside-link").unwrap(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .unwrap();
        assert_eq!(facts(link.as_fd()).unwrap().kind, Kind::Symlink);
        let _socket = UnixListener::bind(tree.0.join("home/socket")).unwrap();
        let socket = open_beneath(root.as_fd(), Path::new("socket"), Links::Refuse).unwrap();
        assert_eq!(facts(socket.as_fd()).unwrap().kind, Kind::Other);
    }

    #[test]
    fn directory_names_are_sorted_and_each_call_starts_fresh() {
        let tree = Tree::new();
        let root = tree.root();
        let raw_name = OsString::from_vec(vec![0xff]);
        fs::write(tree.0.join("home").join(&raw_name), b"").unwrap();
        let raw_file = open_beneath(root.as_fd(), Path::new(&raw_name), Links::Refuse).unwrap();
        assert_eq!(facts(raw_file.as_fd()).unwrap().kind, Kind::File);
        let mut expected: Vec<OsString> = [
            "dir-link",
            "file",
            "inside-link",
            "nested",
            "outside-dir",
            "outside-link",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        expected.push(raw_name);
        expected.sort();
        for _ in 0..2 {
            assert_eq!(read_dir_names(root.as_fd()).unwrap(), expected);
        }
        let empty = open_beneath(root.as_fd(), Path::new("nested/deep"), Links::Refuse).unwrap();
        assert!(read_dir_names(empty.as_fd()).unwrap().is_empty());
        let file = open_beneath(root.as_fd(), Path::new("file"), Links::Refuse).unwrap();
        assert_eq!(
            read_dir_names(file.as_fd()).unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );
    }

    #[test]
    fn magic_links_are_refused() {
        let tree = Tree::new();
        let root = tree.root();
        let proc_fds = open_root(Path::new("/proc/self/fd")).unwrap();
        let name = root.as_raw_fd().to_string();
        for links in [Links::Beneath, Links::Refuse] {
            assert_denied(open_beneath(proc_fds.as_fd(), Path::new(&name), links));
        }
        assert_denied(fallback_walk(proc_fds.as_fd(), Path::new(&name)));
    }
}
