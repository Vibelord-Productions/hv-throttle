//! The raw child-command constructors required by A25 and XC-08.
//!
//! Both constructors remove the fixed reserved-provider environment names.
//! Callers choose stdin, working directory, environment allowlists, and all
//! other process settings. This module makes no domain decision.
//!
//! # Pre-exec contract
//!
//! Construction never closes or passes descriptors. Every descriptor that
//! holds a Hypervibe lock must be opened close-on-exec, the standard library's
//! default, so a child cannot keep that lock alive after its owner exits.
//! The flock held by `local_socket` follows this rule already.
//! Owners install any explicit descriptor inheritance separately.

use std::ffi::OsStr;
use std::process::Command;

/// The fixed reserved-provider environment names removed from every child.
/// Keep the names and their order equal to throttle-base's table until its
/// constructors become wrappers at the HVQ-67 donor re-pin.
pub const RESERVED_PROVIDER_ENV: [&str; 2] = ["ANTHROPIC_API_KEY2", "OPENAI_API_KEY"];

/// Construct a child command with the reserved-provider environment removed.
/// All other command settings retain the standard library's defaults.
#[allow(clippy::disallowed_methods)]
pub fn child_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    for name in RESERVED_PROVIDER_ENV {
        command.env_remove(name);
    }
    command
}

/// Construct a Tokio child command with the same reserved-provider scrub.
/// The optional `tokio` feature is never enabled by the `hyper` root.
#[cfg(feature = "tokio")]
#[allow(clippy::disallowed_methods)]
pub fn tokio_child_command(program: impl AsRef<OsStr>) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(program);
    for name in RESERVED_PROVIDER_ENV {
        command.env_remove(name);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: &str = "HV_SYS_COMMAND_PROBE";
    const SENTINEL: &str = "HV_SYS_COMMAND_SENTINEL";
    const CANARY: &str = "reserved-child-canary";
    const PROBE_TEST: &str = "command::tests::environment_probe";

    fn assert_probe_passed(output: std::process::Output) {
        assert!(output.status.success(), "probe failed: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
            "probe must execute exactly one test: {output:?}"
        );
    }

    fn assert_reserved_removals(command: &Command) {
        let removals: Vec<_> = command.get_envs().collect();
        let expected: Vec<_> = RESERVED_PROVIDER_ENV
            .iter()
            .map(|name| (OsStr::new(name), None))
            .collect();
        assert_eq!(removals, expected);
    }

    #[test]
    fn child_command_records_reserved_removals() {
        assert_reserved_removals(&child_command("unused"));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_child_command_records_reserved_removals() {
        assert_reserved_removals(tokio_child_command("unused").as_std());
    }

    fn run_parent_probe(kind: &str) {
        let output = child_command(std::env::current_exe().expect("test executable"))
            .args(["--exact", PROBE_TEST])
            .env_clear()
            .envs(RESERVED_PROVIDER_ENV.map(|name| (name, CANARY)))
            .env(SENTINEL, "present")
            .env(PROBE, kind)
            .output()
            .expect("start parent probe with a synthetic environment");
        assert_probe_passed(output);
    }

    #[test]
    fn child_command_scrubs_inherited_reserved_values() {
        run_parent_probe("std-parent");
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_child_command_scrubs_inherited_reserved_values() {
        run_parent_probe("tokio-parent");
    }

    #[test]
    fn environment_probe() {
        let Some(kind) = std::env::var_os(PROBE) else {
            return;
        };
        assert!(std::env::var_os(SENTINEL).as_deref() == Some(OsStr::new("present")));
        if kind == "child" {
            assert!(RESERVED_PROVIDER_ENV
                .iter()
                .all(|name| std::env::var_os(name).is_none()));
            return;
        }

        // The parent verifies that both synthetic values reached its environment.
        assert!(RESERVED_PROVIDER_ENV
            .iter()
            .all(|name| std::env::var_os(name).as_deref() == Some(OsStr::new(CANARY))));
        let executable = std::env::current_exe().expect("test executable");
        let output = match kind.to_str() {
            Some("std-parent") => child_command(executable)
                .args(["--exact", PROBE_TEST])
                .env(PROBE, "child")
                .output()
                .expect("start scrubbed child probe"),
            #[cfg(feature = "tokio")]
            Some("tokio-parent") => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime")
                .block_on(async {
                    tokio_child_command(executable)
                        .args(["--exact", PROBE_TEST])
                        .env(PROBE, "child")
                        .output()
                        .await
                        .expect("start scrubbed Tokio child probe")
                }),
            _ => panic!("invalid probe kind"),
        };
        assert_probe_passed(output);
    }

    #[cfg(target_os = "linux")]
    fn descriptor_targets() -> Vec<std::path::PathBuf> {
        std::fs::read_dir("/proc/self/fd")
            .expect("list process descriptors")
            .filter_map(|entry| {
                let path = entry.expect("descriptor entry").path();
                match std::fs::read_link(path) {
                    Ok(target) => Some(target),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => panic!("read descriptor target: {error}"),
                }
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_probe() {
        let Some(path) = std::env::var_os("HV_SYS_COMMAND_LOCK_PATH") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        assert!(
            !descriptor_targets().contains(&path),
            "child inherited a close-on-exec lock descriptor"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_flock_descriptor_opened_with_std_does_not_reach_the_child() {
        use std::os::fd::AsRawFd;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "hv-sys-command-lock-{}-{nonce}",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("create lock file with the standard close-on-exec default");
        let path = path.canonicalize().expect("canonical lock path");
        // SAFETY: flock takes a live file descriptor and touches no memory.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(result, 0, "take the file lock");
        assert!(descriptor_targets().contains(&path));

        let output = child_command(std::env::current_exe().expect("test executable"))
            .args(["--exact", "command::tests::descriptor_probe"])
            .env_clear()
            .env("HV_SYS_COMMAND_LOCK_PATH", &path)
            .output()
            .expect("start descriptor probe");
        drop(file);
        std::fs::remove_file(path).expect("remove test lock file");
        assert_probe_passed(output);
    }
}
