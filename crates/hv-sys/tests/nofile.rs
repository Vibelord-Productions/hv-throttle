#![cfg(unix)]

// Keep pre-exec probes in a separate test process. Forked children inherit
// concurrent unit tests' socket locks until exec closes their descriptors.

use hv_sys::command::child_command;
use hv_sys::nofile::{nofile_limits, raise_nofile_soft_limit};
use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

fn shell_command() -> Command {
    let mut command = child_command("sh");
    command.env_clear().args(["-c", "ulimit -n; ulimit -Hn"]);
    command
}

#[allow(clippy::unnecessary_cast)]
fn shell_limits(command: &mut Command) -> (u64, u64) {
    let output = command.output().expect("spawn the limits probe");
    assert!(output.status.success(), "limits probe failed: {output:?}");
    let stdout = String::from_utf8(output.stdout).expect("limits are UTF-8");
    let limits: Vec<_> = stdout
        .lines()
        .map(|line| match line.trim() {
            "unlimited" => libc::RLIM_INFINITY as u64,
            value => value.parse::<u64>().expect("numeric descriptor limit"),
        })
        .collect();
    assert_eq!(limits.len(), 2, "the shell reports both limits: {stdout}");
    (limits[0], limits[1])
}

/// Set finite test limits only in the child, before the public primitive.
fn set_child_limits(command: &mut Command, soft: u64, hard: u64) {
    // SAFETY: setrlimit uses a valid stack value and is async-signal-safe.
    // The callback allocates nothing and changes only this child's limits.
    unsafe {
        command.pre_exec(move || {
            let limits = libc::rlimit {
                rlim_cur: soft as libc::rlim_t,
                rlim_max: hard as libc::rlim_t,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limits) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[test]
fn nofile_limits_match_a_plain_childs_ulimit() {
    let parent = nofile_limits().expect("read parent limits");
    assert_eq!(shell_limits(&mut shell_command()), parent);
}

#[test]
fn a_child_uses_the_target_below_hard_and_preserves_hard() {
    let (_, hard) = nofile_limits().expect("read parent limits");
    let target = hard.saturating_sub(1).min(128);
    assert!(target >= 16, "the test host needs enough descriptors");
    let mut command = shell_command();
    raise_nofile_soft_limit(&mut command, target);
    assert_eq!(shell_limits(&mut command), (target, hard));
}

#[test]
fn spawning_with_a_soft_limit_leaves_parent_limits_unchanged() {
    let parent = nofile_limits().expect("read parent limits");
    let target = parent.0.saturating_sub(1).min(128);
    assert!(target >= 16, "the test host needs enough descriptors");
    let mut command = shell_command();
    raise_nofile_soft_limit(&mut command, target);
    assert_eq!(nofile_limits().expect("limits after registration"), parent);
    assert_eq!(shell_limits(&mut command), (target, parent.1));
    assert_eq!(nofile_limits().expect("limits after spawn"), parent);
}

#[test]
fn a_child_raises_its_soft_limit_and_clamps_targets_to_its_current_hard_limit() {
    let parent = nofile_limits().expect("read parent limits");
    let hard = parent.1.min(128);
    assert!(hard >= 32, "the test host needs enough descriptors");

    let mut control = shell_command();
    set_child_limits(&mut control, 16, hard);
    assert_eq!(shell_limits(&mut control), (16, hard));

    for target in [hard - 1, hard, hard + 1, u64::MAX] {
        let mut command = shell_command();
        set_child_limits(&mut command, 16, hard);
        raise_nofile_soft_limit(&mut command, target);
        assert_eq!(shell_limits(&mut command), (target.min(hard), hard));
        assert_eq!(nofile_limits().expect("parent limits after spawn"), parent);
    }
}
