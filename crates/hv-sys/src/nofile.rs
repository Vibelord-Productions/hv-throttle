//! Unix descriptor limits for this process and its children.
//!
//! The caller chooses the target. This module supplies no default limit.

use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

/// Read this process's `(soft, hard)` `RLIMIT_NOFILE` limits.
///
/// An unlimited value is returned as the platform's `libc::RLIM_INFINITY`
/// converted to `u64`. Its numeric value can differ between platforms.
#[allow(clippy::unnecessary_cast)] // rlim_t has different widths across Unix targets.
pub fn nofile_limits() -> io::Result<(u64, u64)> {
    let limits = read_nofile_limits()?;
    Ok((limits.rlim_cur as u64, limits.rlim_max as u64))
}

fn read_nofile_limits() -> io::Result<libc::rlimit> {
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes to a valid rlimit on the stack. It retains no
    // pointer and changes no limits. This call is async-signal-safe.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limits)
}

/// Set the child's soft `RLIMIT_NOFILE` limit between fork and exec.
///
/// The soft limit becomes `min(target, hard)`, and the hard limit stays
/// unchanged. An infinite hard limit (`RLIM_INFINITY`) uses `target` directly.
/// A target that cannot fit the platform's `rlim_t` fails the spawn with
/// `EINVAL`. A kernel refusal fails the spawn with its OS error.
///
/// This can lower an existing soft limit. It never changes the parent's limits.
/// The callback reads the child's hard limit when it runs, so earlier pre-exec
/// operations can lower that limit. Later operations can change either limit.
#[allow(clippy::unnecessary_cast)] // rlim_t has different widths across Unix targets.
pub fn raise_nofile_soft_limit(command: &mut Command, target: u64) {
    // SAFETY: the callback uses only getrlimit and setrlimit, both
    // async-signal-safe, and stack values. It allocates nothing and takes no
    // lock. OS errors retain only errno. The callback changes only the child.
    unsafe {
        command.pre_exec(move || {
            let mut limits = read_nofile_limits()?;
            let soft = if limits.rlim_max == libc::RLIM_INFINITY {
                target
            } else {
                target.min(limits.rlim_max as u64)
            };
            #[allow(clippy::useless_conversion)] // rlim_t can be narrower than u64.
            let soft = libc::rlim_t::try_from(soft)
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            limits.rlim_cur = soft;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limits) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::child_command;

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
}
