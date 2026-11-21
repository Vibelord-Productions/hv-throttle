//! A file opened for reading that follows no link at its last component.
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

use std::fs::File;
use std::io;
use std::path::Path;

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

#[cfg(test)]
mod tests {
    use super::open_regular_nofollow;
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
}
