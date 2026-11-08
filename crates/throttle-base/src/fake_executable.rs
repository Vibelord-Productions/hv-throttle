//! Test fixture: fake executables that no fork of the test process can hold
//! open for writing (BEY-7354, BEY-7362).
//!
//! libtest runs a crate's tests on parallel threads of one process, and many
//! of them spawn children. A child forked by one thread inherits a copy of
//! every descriptor the process holds at that instant and keeps it until its
//! own `execve`: `O_CLOEXEC` closes descriptors at the exec, not at the fork.
//! If another thread is inside `std::fs::write` of a fake binary at that
//! instant, the forked child holds a writer on the binary's inode, and an
//! `execve` of that binary fails with `ETXTBSY` ("Text file busy", os error
//! 26) until the child has exec'd or exited. Closing this process's own
//! handle, `chmod` and a rename into place do not close the window: the
//! inherited descriptor names the inode, not the path.
//!
//! MEASURED: Fleet `ci-bw-tools-6abc2c8271b8-bw-bazel-ed8b75` (throttle-worker
//! `codex` shim, BEY-7354), `bey7334-xclass-2` (lanes-terminal
//! `cli::token::tests::offboard_signs_the_machine_its_windows_and_its_views_out`),
//! `ci-bw-tools-8c156a0c7917-bw-bazel-ed8b75`
//! (`cli::token::tests::a_revocation_that_would_block_creation_is_refused`)
//! and `ci-bw-tools-d2e87e49d16b-bw-bazel-ed8b75` (`cli_binary`
//! `an_invocation_that_is_not_utf8_goes_to_the_python_cli_unchanged`) each
//! failed one test with `Text file busy` on a fake its fixture had written
//! from the test process (BEY-7362). INFERRED: the writer in those runs was a
//! sibling test's fork; it was not traced.
//!
//! [`write_fake_executable`] therefore never opens the executable's inode for
//! writing in the calling process. A child `/bin/sh` (an interpreter no test
//! writes) receives the bytes on its stdin, writes them to a sibling staging
//! name and makes it executable; the caller reaps it and only then renames the
//! staging file onto the final path. The only writer of the inode lived in
//! that child and died with it, so no process holds the executable open for
//! writing when a test spawns it, and the only descriptor of the caller a
//! racing fork can inherit meanwhile is the pipe. It is the remedy
//! `studio_host::zellij` (DEF-1142 (e)) and `rc_deepseek_launch` (BEY-7177)
//! carry locally, kept here so every crate's tests can share one copy: the
//! leaf crate is already a dependency of each of them, so sharing it needs no
//! new dependency, feature or build target. Production code never calls it.
//!
//! The rename also means a writer held on whatever the path named before
//! (the copy a racing fork inherited from an earlier in-place write) never
//! reaches the published file; lanes-terminal's
//! `cli::token::tests::a_writer_held_on_the_stand_in_cannot_make_the_published_one_busy`
//! holds exactly that writer and fails every run if this helper, or a fixture
//! that should call it, goes back to writing in place.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The sibling staging name the writer shell creates before the rename.
fn staging_path(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(
        path.file_name()
            .expect("a fake executable path names a file"),
    );
    name.push(".staged");
    path.with_file_name(name)
}

/// Publish `script` at `path` as a 0755 executable whose inode the calling
/// process never opened for writing.
///
/// The bytes travel on the writer's stdin, so no part of the script is ever a
/// shell word: quotes, `$` and newlines are written byte for byte. A test
/// fixture: any failure panics with the path it was writing.
pub fn write_fake_executable(path: &Path, script: &str) {
    let staged = staging_path(path);
    // A stale staging file is unlinked so the writer creates a fresh inode
    // rather than truncating one some earlier process might still hold.
    match std::fs::remove_file(&staged) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("clear {}: {e}", staged.display()),
    }
    let mut writer = crate::ordinary_child_command("/bin/sh")
        .args(["-c", "umask 077; cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&staged)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn the writer for {}: {e}", path.display()));
    let mut stdin = writer.stdin.take().expect("the writer's stdin is piped");
    stdin
        .write_all(script.as_bytes())
        .unwrap_or_else(|e| panic!("send the bytes of {}: {e}", path.display()));
    // EOF: the writer's `cat` finishes, closes its descriptor and exits.
    drop(stdin);
    let wrote = writer
        .wait()
        .unwrap_or_else(|e| panic!("reap the writer for {}: {e}", path.display()));
    assert!(
        wrote.success(),
        "the writer did not publish {}: {wrote}",
        staged.display()
    );
    std::fs::rename(&staged, path)
        .unwrap_or_else(|e| panic!("rename {} into place: {e}", staged.display()));
}

#[cfg(all(test, unix))]
mod tests {
    use super::write_fake_executable;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    /// The script arrives byte for byte as a 0755 file that runs, no staging
    /// name is left beside it, and a second publication replaces the file
    /// with a new inode rather than writing through the old one.
    #[test]
    fn a_script_is_published_byte_for_byte_as_a_fresh_0755_inode_that_runs() {
        let dir = std::env::temp_dir().join(format!(
            "throttle-base-fake-executable-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("fake");
        let script = "#!/bin/sh\n# quotes ' \" and $HOME stay literal\nprintf '%s|' \"$@\"\n";
        write_fake_executable(&path, script);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), script);
        let first = std::fs::metadata(&path).expect("metadata");
        assert_eq!(first.permissions().mode() & 0o7777, 0o755);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["fake"], "no staging name is left behind");
        let ran = crate::ordinary_child_command(&path)
            .args(["a b", "$x"])
            .output()
            .expect("the published fake runs");
        assert!(ran.status.success(), "{ran:?}");
        assert_eq!(ran.stdout, b"a b|$x|");

        write_fake_executable(&path, "#!/bin/sh\nexit 3\n");
        let second = std::fs::metadata(&path).expect("metadata");
        assert_ne!(
            (first.dev(), first.ino()),
            (second.dev(), second.ino()),
            "a republication is a new inode renamed into place"
        );
        let status = crate::ordinary_child_command(&path)
            .status()
            .expect("the republished fake runs");
        assert_eq!(status.code(), Some(3));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
