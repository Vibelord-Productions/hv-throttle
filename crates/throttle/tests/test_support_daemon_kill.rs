//! The test-support daemon's kill, while another process holds a copy of its
//! listener (the known-red name
//! `test_support_daemon_starts_serves_and_is_killable`, seen twice on loaded
//! workers).
//!
//! Every test of one binary runs in one process. A test that starts a
//! program forks first and execs after, and close-on-exec closes the
//! child's copies of this process's descriptors only at the exec. Between
//! the two, the child holds a copy of every listening socket the process
//! has open. A copy keeps that socket accepting, so a connect made then is
//! accepted even after the daemon's own listener is closed.
//!
//! This file plants that child on purpose: one that only sleeps and exits.
//! It is a binary of its own so that the child holds no other test's socket.

use std::time::Duration;

use throttle::test_support::daemon::{start_daemon, DaemonSpec};

const DAEMON_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// How long the planted child holds its copies: well inside the bound.
const CHILD_HOLDS_FOR_NANOS: libc::c_long = 500_000_000;

/// Fork a child that holds this process's descriptors for half a second,
/// then exits. The child calls only async-signal-safe functions.
#[allow(unsafe_code)]
fn fork_a_child_that_holds_the_descriptors() -> libc::pid_t {
    // SAFETY: after the fork the child calls only nanosleep and _exit, both
    // async-signal-safe, so the other threads of this process do not matter.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let wait = libc::timespec {
            tv_sec: 0,
            tv_nsec: CHILD_HOLDS_FOR_NANOS,
        };
        // SAFETY: as above.
        unsafe {
            libc::nanosleep(&wait, std::ptr::null_mut());
            libc::_exit(0);
        }
    }
    pid
}

/// Wait for the planted child, so it is not left a zombie.
#[allow(unsafe_code)]
fn reap(pid: libc::pid_t) {
    let mut status = 0;
    // SAFETY: `pid` is this process's own child, waited for once.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "the planted child is reaped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_killed_daemon_is_refused_although_a_forked_child_holds_a_copy_of_its_listener() {
    let mut handle = tokio::time::timeout(DAEMON_IO_TIMEOUT, start_daemon(DaemonSpec::new()))
        .await
        .expect("daemon must serve its startup catalog");
    let child = fork_a_child_that_holds_the_descriptors();
    handle.kill_and_assert_closed(DAEMON_IO_TIMEOUT).await;
    tokio::task::spawn_blocking(move || reap(child))
        .await
        .expect("the reap ran");
}
