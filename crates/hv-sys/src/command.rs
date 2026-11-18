//! The raw and opaque child-command constructors required by A25 and XC-08.
//!
//! The raw [`child_command`] and [`tokio_child_command`] constructors remove
//! the fixed reserved-provider environment names. The opaque
//! [`ordinary_child_command`] and [`ordinary_tokio_child_command`] builders
//! remove those names again immediately before launch. Callers choose stdin,
//! working directory, environment allowlists, and all other process settings.
//! This module makes no domain decision.
//!
//! # Pre-exec contract
//!
//! Construction never closes or passes descriptors. Every descriptor that
//! holds a Hypervibe lock must be opened close-on-exec, the standard library's
//! default, so a child cannot keep that lock alive after its owner exits.
//! The flock held by `local_socket` follows this rule already.
//! Owners install any explicit descriptor inheritance separately.

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};

/// The fixed reserved-provider environment names removed from every child.
/// Keep the names and their order equal to throttle-base's table until its
/// constructors become wrappers at the HVQ-67 donor re-pin.
pub const RESERVED_PROVIDER_ENV: [&str; 2] = ["ANTHROPIC_API_KEY2", "OPENAI_API_KEY"];

fn scrub_reserved_provider_environment(command: &mut Command) {
    for name in RESERVED_PROVIDER_ENV {
        command.env_remove(name);
    }
}

/// Construct a child command with the reserved-provider environment removed.
/// All other command settings retain the standard library's defaults.
#[allow(clippy::disallowed_methods)]
pub fn child_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    scrub_reserved_provider_environment(&mut command);
    command
}

/// Construct a Tokio child command with the same reserved-provider scrub.
/// The optional `tokio` feature is never enabled by the `hyper` root.
#[cfg(feature = "tokio")]
#[allow(clippy::disallowed_methods)]
pub fn tokio_child_command(program: impl AsRef<OsStr>) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(program);
    scrub_reserved_provider_environment(command.as_std_mut());
    command
}

/// An opaque synchronous builder for an ordinary child.
///
/// The builder removes both reserved-provider names immediately before every
/// terminal launch operation. The wrapped [`Command`] is deliberately opaque:
/// it exposes no `Deref`, `AsMut`, `into_inner`, arbitrary `pre_exec` callback,
/// public field, or `Debug` implementation. `Command` debug output can include
/// configured environment values, so this type does not expose that output.
///
/// ```compile_fail
/// use hv_sys::command::ordinary_child_command;
/// let builder = ordinary_child_command("echo");
/// let _ = format!("{builder:?}");
/// ```
///
/// ```compile_fail
/// use hv_sys::command::ordinary_child_command;
/// use std::process::Command;
/// let builder = ordinary_child_command("echo");
/// let _: &Command = &*builder;
/// ```
///
/// ```
/// use hv_sys::command::ordinary_child_command;
/// let mut builder = ordinary_child_command("echo");
/// builder.arg("hello").env("EXAMPLE", "value").current_dir(".");
/// ```
pub struct OrdinaryChildCommand {
    command: Command,
}

impl OrdinaryChildCommand {
    fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            command: child_command(program),
        }
    }

    fn scrub_before_launch(&mut self) {
        scrub_reserved_provider_environment(&mut self.command);
    }

    /// Add one argument. Reserved-provider names remain scrubbed at launch.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    /// Add arguments. Reserved-provider names remain scrubbed at launch.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    /// Set an environment value. Reserved-provider names are scrubbed at launch.
    pub fn env<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.env(key, value);
        self
    }

    /// Set several environment values. Reserved-provider names are scrubbed at launch.
    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.envs(vars);
        self
    }

    /// Remove one environment value. Reserved-provider names are scrubbed at launch.
    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.command.env_remove(key);
        self
    }

    /// Clear the environment. Reserved-provider names are scrubbed at launch.
    pub fn env_clear(&mut self) -> &mut Self {
        self.command.env_clear();
        self
    }

    /// Set the child working directory. Reserved-provider names are scrubbed at launch.
    pub fn current_dir(&mut self, directory: impl AsRef<Path>) -> &mut Self {
        self.command.current_dir(directory);
        self
    }

    /// Configure child standard input. Reserved-provider names are scrubbed at launch.
    pub fn stdin(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdin(configuration);
        self
    }

    /// Configure child standard output. Reserved-provider names are scrubbed at launch.
    pub fn stdout(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdout(configuration);
        self
    }

    /// Configure child standard error. Reserved-provider names are scrubbed at launch.
    pub fn stderr(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stderr(configuration);
        self
    }

    /// Set the child process group on Unix. Reserved-provider names are scrubbed at launch.
    #[cfg(unix)]
    pub fn process_group(&mut self, process_group: i32) -> &mut Self {
        use std::os::unix::process::CommandExt as _;
        self.command.process_group(process_group);
        self
    }

    /// Install the reviewed parent-death policy. Reserved-provider names are scrubbed at launch.
    #[cfg(unix)]
    pub fn die_with_parent(&mut self) -> &mut Self {
        crate::process::ChildCommandExt::die_with_parent(&mut self.command);
        self
    }

    /// Make the child the leader of a new session, the reviewed policy of a
    /// detached ordinary worker. Reserved-provider names are scrubbed at launch.
    #[cfg(unix)]
    pub fn create_new_session(&mut self) -> &mut Self {
        crate::process::ChildCommandExt::create_new_session(&mut self.command);
        self
    }

    /// Spawn the child after removing reserved-provider names immediately before launch.
    pub fn spawn(&mut self) -> std::io::Result<Child> {
        self.scrub_before_launch();
        self.command.spawn()
    }

    /// Wait for the child after removing reserved-provider names immediately before launch.
    pub fn status(&mut self) -> std::io::Result<ExitStatus> {
        self.scrub_before_launch();
        self.command.status()
    }

    /// Collect child output after removing reserved-provider names immediately before launch.
    pub fn output(&mut self) -> std::io::Result<Output> {
        self.scrub_before_launch();
        self.command.output()
    }

    /// Replace this process with the program after removing reserved-provider
    /// names immediately before the replacement. It returns only when the
    /// replacement failed, with the reason.
    #[cfg(unix)]
    pub fn exec(&mut self) -> std::io::Error {
        use std::os::unix::process::CommandExt as _;
        self.scrub_before_launch();
        self.command.exec()
    }
}

/// An opaque Tokio builder for an ordinary child.
///
/// The builder removes both reserved-provider names immediately before every
/// asynchronous terminal launch operation. The wrapped Tokio command is
/// deliberately opaque and has no public field, `Deref`, `AsMut`,
/// `into_inner`, arbitrary `pre_exec` callback, or `Debug` implementation.
#[cfg(feature = "tokio")]
pub struct OrdinaryTokioChildCommand {
    command: tokio::process::Command,
}

#[cfg(feature = "tokio")]
impl OrdinaryTokioChildCommand {
    fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            command: tokio_child_command(program),
        }
    }

    fn scrub_before_launch(&mut self) {
        scrub_reserved_provider_environment(self.command.as_std_mut());
    }

    /// Add one argument. Reserved-provider names remain scrubbed at launch.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    /// Add arguments. Reserved-provider names remain scrubbed at launch.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    /// Set an environment value. Reserved-provider names are scrubbed at launch.
    pub fn env<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.env(key, value);
        self
    }

    /// Set several environment values. Reserved-provider names are scrubbed at launch.
    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.envs(vars);
        self
    }

    /// Remove one environment value. Reserved-provider names are scrubbed at launch.
    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.command.env_remove(key);
        self
    }

    /// Clear the environment. Reserved-provider names are scrubbed at launch.
    pub fn env_clear(&mut self) -> &mut Self {
        self.command.env_clear();
        self
    }

    /// Set the child working directory. Reserved-provider names are scrubbed at launch.
    pub fn current_dir(&mut self, directory: impl AsRef<Path>) -> &mut Self {
        self.command.current_dir(directory);
        self
    }

    /// Configure child standard input. Reserved-provider names are scrubbed at launch.
    pub fn stdin(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdin(configuration);
        self
    }

    /// Configure child standard output. Reserved-provider names are scrubbed at launch.
    pub fn stdout(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdout(configuration);
        self
    }

    /// Configure child standard error. Reserved-provider names are scrubbed at launch.
    pub fn stderr(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stderr(configuration);
        self
    }

    /// Set whether Tokio kills the child when this builder's child handle drops.
    /// Reserved-provider names remain scrubbed at launch.
    pub fn kill_on_drop(&mut self, kill_on_drop: bool) -> &mut Self {
        self.command.kill_on_drop(kill_on_drop);
        self
    }

    /// Set the child process group on Unix. Reserved-provider names are scrubbed at launch.
    #[cfg(unix)]
    pub fn process_group(&mut self, process_group: i32) -> &mut Self {
        self.command.process_group(process_group);
        self
    }

    /// Spawn the child after removing reserved-provider names immediately before launch.
    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {
        self.scrub_before_launch();
        self.command.spawn()
    }

    /// Wait for the child after removing reserved-provider names immediately before launch.
    pub async fn status(&mut self) -> std::io::Result<ExitStatus> {
        self.scrub_before_launch();
        self.command.status().await
    }

    /// Collect child output after removing reserved-provider names immediately before launch.
    pub async fn output(&mut self) -> std::io::Result<Output> {
        self.scrub_before_launch();
        self.command.output().await
    }
}

/// Construct an opaque ordinary child builder that scrubs reserved-provider
/// names immediately before each terminal launch operation.
pub fn ordinary_child_command(program: impl AsRef<OsStr>) -> OrdinaryChildCommand {
    OrdinaryChildCommand::new(program)
}

/// Construct an opaque Tokio ordinary child builder that scrubs
/// reserved-provider names immediately before each terminal launch operation.
#[cfg(feature = "tokio")]
pub fn ordinary_tokio_child_command(program: impl AsRef<OsStr>) -> OrdinaryTokioChildCommand {
    OrdinaryTokioChildCommand::new(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: &str = "HV_SYS_COMMAND_PROBE";
    const SENTINEL: &str = "HV_SYS_COMMAND_SENTINEL";
    const CANARY: &str = "reserved-child-canary";
    const PROBE_TEST: &str = "command::tests::environment_probe";
    const CHILD_OBSERVATION: &str =
        "HV_SYS_PROBE_OBSERVED kind=child sentinel=present reserved=absent";
    const STD_PARENT_OBSERVATION: &str =
        "HV_SYS_PROBE_OBSERVED kind=std-parent sentinel=present reserved=present";
    const TOKIO_PARENT_OBSERVATION: &str =
        "HV_SYS_PROBE_OBSERVED kind=tokio-parent sentinel=present reserved=present";
    #[cfg(unix)]
    const EXEC_PARENT_OBSERVATION: &str =
        "HV_SYS_PROBE_OBSERVED kind=exec-parent sentinel=present reserved=present";
    #[cfg(unix)]
    const SESSION_PROBE: &str = "HV_SYS_COMMAND_SESSION_PROBE";
    #[cfg(unix)]
    const SESSION_PROBE_TEST: &str = "command::tests::session_probe";

    fn assert_test_passed(output: &std::process::Output) {
        assert!(output.status.success(), "probe failed: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
            "probe must execute exactly one test: {output:?}"
        );
    }

    fn assert_probe_passed(output: std::process::Output, expected_observation: &str) {
        assert_test_passed(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let observations: Vec<_> = stdout
            .lines()
            .filter(|line| *line == expected_observation)
            .collect();
        assert_eq!(
            observations,
            vec![expected_observation],
            "probe must print exactly the expected observation: {output:?}"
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
            .args(["--nocapture", "--exact", PROBE_TEST])
            .env_clear()
            .envs(RESERVED_PROVIDER_ENV.map(|name| (name, CANARY)))
            .env(SENTINEL, "present")
            .env(PROBE, kind)
            .output()
            .expect("start parent probe with a synthetic environment");
        let expected_observation = match kind {
            "std-parent" => STD_PARENT_OBSERVATION,
            "tokio-parent" => TOKIO_PARENT_OBSERVATION,
            _ => panic!("invalid probe kind"),
        };
        assert_probe_passed(output, expected_observation);
    }

    #[test]
    fn child_command_scrubs_inherited_reserved_values() {
        run_parent_probe("std-parent");
    }

    #[test]
    fn a_reserved_name_added_after_construction_never_reaches_the_child() {
        let mut command = ordinary_child_command(std::env::current_exe().expect("test executable"));
        command
            .args(["--nocapture", "--exact", PROBE_TEST])
            .env_clear();
        for name in RESERVED_PROVIDER_ENV {
            command.env(name, CANARY);
        }
        command.env(SENTINEL, "present").env(PROBE, "child");
        assert_probe_passed(
            command.output().expect("start ordinary child probe"),
            CHILD_OBSERVATION,
        );
    }

    #[test]
    fn a_bulk_envs_after_construction_is_scrubbed_at_launch() {
        let mut command = ordinary_child_command(std::env::current_exe().expect("test executable"));
        command
            .args(["--nocapture", "--exact", PROBE_TEST])
            .env_clear();
        let mut environment = RESERVED_PROVIDER_ENV.map(|name| (name, CANARY)).to_vec();
        environment.extend([(SENTINEL, "present"), (PROBE, "child")]);
        command.envs(environment);
        assert_probe_passed(
            command.output().expect("start ordinary bulk-env probe"),
            CHILD_OBSERVATION,
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_child_command_scrubs_inherited_reserved_values() {
        run_parent_probe("tokio-parent");
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn a_tokio_reserved_name_added_after_construction_never_reaches_the_child() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(async {
                let mut command =
                    ordinary_tokio_child_command(std::env::current_exe().expect("test executable"));
                command
                    .args(["--nocapture", "--exact", PROBE_TEST])
                    .env_clear();
                for name in RESERVED_PROVIDER_ENV {
                    command.env(name, CANARY);
                }
                command.env(SENTINEL, "present").env(PROBE, "child");
                let output = command.output().await.expect("start Tokio child probe");
                assert_probe_passed(output, CHILD_OBSERVATION);
            });
    }

    #[cfg(unix)]
    #[test]
    fn exec_scrubs_reserved_names_before_it_replaces_the_process() {
        // Mutation that must make this red: `exec` replaces the process
        // without the builder's last removal, so a reserved name set after
        // construction reaches the program it runs.
        let output = child_command(std::env::current_exe().expect("test executable"))
            .args(["--nocapture", "--exact", PROBE_TEST])
            .env_clear()
            .envs(RESERVED_PROVIDER_ENV.map(|name| (name, CANARY)))
            .env(SENTINEL, "present")
            .env(PROBE, "exec-parent")
            .output()
            .expect("start the process that execs the probe");
        // The exec'd program is this test binary again: it runs the one probe
        // and prints the harness's result line in the parent's place.
        assert_test_passed(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let observations: Vec<_> = stdout
            .lines()
            .filter(|line| line.starts_with("HV_SYS_PROBE_OBSERVED"))
            .collect();
        assert_eq!(
            observations,
            vec![EXEC_PARENT_OBSERVATION, CHILD_OBSERVATION],
            "the reserved values must reach the process that execs and not the program it execs: {output:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn session_probe() {
        // The plain test harness entry has no probe environment and may return early.
        if std::env::var_os(SESSION_PROBE).is_none() {
            return;
        }
        // SAFETY: `getsid` and `getpid` take no pointers and touch no memory.
        let (session, process) = unsafe { (libc::getsid(0), libc::getpid()) };
        println!(
            "HV_SYS_SESSION_PROBE_OBSERVED leads={}",
            if session == process { "yes" } else { "no" }
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_child_with_a_new_session_leads_it() {
        // Mutation that must make this red: `create_new_session` installs
        // nothing, so the child stays in its parent's session.
        for (new_session, expected) in [
            (true, "HV_SYS_SESSION_PROBE_OBSERVED leads=yes"),
            (false, "HV_SYS_SESSION_PROBE_OBSERVED leads=no"),
        ] {
            let mut command =
                ordinary_child_command(std::env::current_exe().expect("test executable"));
            command
                .args(["--nocapture", "--exact", SESSION_PROBE_TEST])
                .env_clear()
                .env(SESSION_PROBE, "1");
            if new_session {
                command.create_new_session();
            }
            assert_probe_passed(
                command.output().expect("start the session probe"),
                expected,
            );
        }
    }

    #[test]
    fn environment_probe() {
        let Some(kind) = std::env::var_os(PROBE) else {
            // The plain test harness entry has no probe environment and may return early.
            return;
        };
        let sentinel = if std::env::var_os(SENTINEL).as_deref() == Some(OsStr::new("present")) {
            "present"
        } else {
            "absent"
        };
        let reserved = if RESERVED_PROVIDER_ENV
            .iter()
            .all(|name| std::env::var_os(name).is_none())
        {
            "absent"
        } else {
            "present"
        };
        println!(
            "HV_SYS_PROBE_OBSERVED kind={} sentinel={sentinel} reserved={reserved}",
            kind.to_string_lossy()
        );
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
                .args(["--nocapture", "--exact", PROBE_TEST])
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
                        .args(["--nocapture", "--exact", PROBE_TEST])
                        .env(PROBE, "child")
                        .output()
                        .await
                        .expect("start scrubbed Tokio child probe")
                }),
            #[cfg(unix)]
            Some("exec-parent") => {
                let mut command = ordinary_child_command(executable);
                command.args(["--nocapture", "--exact", PROBE_TEST]);
                // Set after construction: only the removal at `exec` itself
                // can keep these from the program that replaces this process.
                for name in RESERVED_PROVIDER_ENV {
                    command.env(name, CANARY);
                }
                command.env(PROBE, "child");
                panic!("exec returned: {}", command.exec());
            }
            _ => panic!("invalid probe kind"),
        };
        assert_probe_passed(output, CHILD_OBSERVATION);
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
        // The plain test harness entry has no lock path and may return early;
        // the parent asserts the observation line, so a launch that drops the
        // path fails there.
        let Some(path) = std::env::var_os("HV_SYS_COMMAND_LOCK_PATH") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        let inherited = descriptor_targets().contains(&path);
        println!(
            "HV_SYS_DESCRIPTOR_PROBE_OBSERVED inherited={}",
            if inherited { "yes" } else { "no" }
        );
        assert!(
            !inherited,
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
            .args(["--nocapture", "--exact", "command::tests::descriptor_probe"])
            .env_clear()
            .env("HV_SYS_COMMAND_LOCK_PATH", &path)
            .output()
            .expect("start descriptor probe");
        drop(file);
        std::fs::remove_file(path).expect("remove test lock file");
        assert_probe_passed(output, "HV_SYS_DESCRIPTOR_PROBE_OBSERVED inherited=no");
    }
}
