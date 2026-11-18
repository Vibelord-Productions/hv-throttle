//! What each throttle-base process constructor hands its child in the
//! environment, read in a real child and compared as SORTED KEY SETS, never
//! as counts (VIBE-2330's acceptance; item 3 of VIBE-3462).
//!
//! These tests pinned the constructors before any of them moved, so a move
//! that changes one key is red. Since A25 step 2 the synchronous ordinary
//! builder is `hv_sys::command`'s, re-exported by throttle-base; the Tokio
//! builder and the replacement daemon's constructor are throttle-base's own.
//! Every test reaches its constructor through throttle-base's name:
//!
//! - `ordinary_child_command` and `ordinary_tokio_child_command` scrub the
//!   two reserved-provider names and keep everything else. The scrub runs
//!   again at the terminal operation, so a caller that sets a reserved name
//!   after construction, or copies its whole environment in, cannot undo it.
//! - `replacement_daemon_command` scrubs NOTHING: the daemon handoff keeps
//!   its parent's whole environment, the two reserved names included (one of
//!   them is a legitimate generic source for the daemon while its reserved
//!   pool is off). An earlier rewrite made this an ordinary child and was
//!   backed out for exactly that.
//!
//! How a set is read. A constructor's kept set depends on what its caller's
//! own environment holds, so each row runs three processes of this test
//! binary: the test starts a LAUNCHER whose environment holds the probe
//! names; the launcher builds the command with the constructor under test
//! and runs a PROBE; the probe prints which probe names it has. Only names
//! are printed, never a value.
//!
//! The scrub is by EXACT NAME. Near names (a reserved name without its last
//! character, a reserved name with one more, a reserved name in lower case)
//! are in every launcher's environment and every constructor must keep
//! them, so a scrub by prefix, by pattern or without regard to case is red.

use std::ffi::{OsStr, OsString};
use std::process::ExitStatus;

use throttle_base::{
    ordinary_child_command, ordinary_tokio_child_command, replacement_daemon_command,
    RESERVED_PROVIDER_ENV_NAMES,
};

/// A name the launcher inherits and never touches.
const INHERITED_SENTINEL: &str = "THROTTLE_A25_INHERITED_SENTINEL";
/// A name the launcher sets on the command after constructing it.
const LATE_SENTINEL: &str = "THROTTLE_A25_LATE_SENTINEL";
/// Names that are NOT reserved though they look it: every launcher inherits
/// them and every constructor must keep them.
#[cfg(unix)]
const NEAR_NAMES: [&str; 3] = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY2", "openai_api_key"];
/// The same without the lower-case form, where a system folds the case of a
/// name and the lower-case form IS the reserved name.
#[cfg(not(unix))]
const NEAR_NAMES: [&str; 2] = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY2"];
/// Which helper a process of this binary is: unset in the tests themselves.
const ROLE: &str = "THROTTLE_A25_ROLE";
/// The constructor the launcher uses.
const CONSTRUCTOR: &str = "THROTTLE_A25_CONSTRUCTOR";
/// What the launcher does to the command after constructing it.
const AFTER: &str = "THROTTLE_A25_AFTER";
/// The terminal operation the launcher ends its command with.
const TERMINAL: &str = "THROTTLE_A25_TERMINAL";
/// The line the probe prints its names on.
const KEYS: &str = "A25-KEYS:";

/// Every name a probe reports on, sorted.
fn probe_names() -> Vec<&'static str> {
    let mut names = vec![INHERITED_SENTINEL, LATE_SENTINEL];
    names.extend(NEAR_NAMES);
    names.extend(RESERVED_PROVIDER_ENV_NAMES);
    names.sort_unstable();
    names
}

/// What a launcher inherits in the reserved names.
#[derive(Clone, Copy, Debug)]
enum Inherited {
    /// Both reserved names are in the launcher's own environment.
    Reserved,
    /// Neither is.
    Clean,
}

/// What a launcher does to the command after constructing it.
#[derive(Clone, Copy, Debug)]
enum After {
    /// Nothing.
    Nothing,
    /// Sets both reserved names and the late sentinel.
    SetsNames,
    /// Copies its whole environment in, as `envs(std::env::vars_os())`.
    CopiesEnvironment,
}

impl After {
    fn word(self) -> &'static str {
        match self {
            After::Nothing => "nothing",
            After::SetsNames => "sets-names",
            After::CopiesEnvironment => "copies-environment",
        }
    }
}

/// Run one row, the launcher ending its command with `status`.
fn kept(constructor: &str, inherited: Inherited, after: After) -> Vec<String> {
    kept_at(constructor, inherited, after, "status")
}

/// Run one row: a launcher with `inherited` in its environment builds a
/// command with `constructor`, does `after` to it and runs the probe by the
/// terminal operation `terminal`. The probe's names, sorted.
fn kept_at(constructor: &str, inherited: Inherited, after: After, terminal: &str) -> Vec<String> {
    let executable = std::env::current_exe().expect("this test binary");
    // The launcher is started through hv-sys's raw constructor, which removes
    // the reserved names; a row that wants them inherited sets them again.
    let mut launcher = hv_sys::command::child_command(&executable);
    launcher
        .args(["--exact", "launcher_helper", "--nocapture"])
        .env(ROLE, "launcher")
        .env(CONSTRUCTOR, constructor)
        .env(AFTER, after.word())
        .env(TERMINAL, terminal)
        .env(INHERITED_SENTINEL, "present")
        .env_remove(LATE_SENTINEL);
    for name in NEAR_NAMES {
        launcher.env(name, "present");
    }
    if let Inherited::Reserved = inherited {
        for name in RESERVED_PROVIDER_ENV_NAMES {
            launcher.env(name, "present");
        }
    }
    let output = launcher.output().expect("run the launcher");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{constructor}, {inherited:?}, {after:?}, {terminal}: the launcher failed: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // A harness that runs one test thread prints the test's name before the
    // test's own first line, so the marker is looked for inside each line.
    let lines: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.find(KEYS).map(|at| &line[at + KEYS.len()..]))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "{constructor}, {inherited:?}, {after:?}, {terminal}: the probe printed {} key lines: {stdout}",
        lines.len()
    );
    let mut keys: Vec<String> = lines[0]
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    keys.sort_unstable();
    keys
}

fn names(list: &[&str]) -> Vec<String> {
    let mut list: Vec<String> = list.iter().map(|name| (*name).to_owned()).collect();
    list.sort_unstable();
    list
}

/// What every launcher inherits and every constructor keeps (the inherited
/// sentinel and the near names), with `more`, sorted.
fn always_kept(more: &[&'static str]) -> Vec<String> {
    let mut list = vec![INHERITED_SENTINEL];
    list.extend(NEAR_NAMES);
    list.extend(more);
    names(&list)
}

/// The three rows of an ordinary child: the reserved names never reach it,
/// however they come, and nothing else is taken away.
fn ordinary_rows(constructor: &str) {
    assert_eq!(
        kept(constructor, Inherited::Reserved, After::Nothing),
        always_kept(&[]),
        "{constructor}: inherited reserved names must be scrubbed and the rest kept, the near names included"
    );
    assert_eq!(
        kept(constructor, Inherited::Clean, After::SetsNames),
        always_kept(&[LATE_SENTINEL]),
        "{constructor}: reserved names set after construction must be scrubbed at launch, and a late ordinary name kept"
    );
    assert_eq!(
        kept(constructor, Inherited::Reserved, After::CopiesEnvironment),
        always_kept(&[]),
        "{constructor}: copying the whole environment in after construction must not bring the reserved names back"
    );
}

#[test]
fn the_ordinary_child_keeps_all_but_the_reserved_names() {
    // Mutation that must make this red: the scrub forgets one reserved
    // name, or runs at construction only and not again before launch.
    ordinary_rows("ordinary");
}

/// The scrub runs at every terminal operation, not only at `status`: a
/// reserved name set after construction, or copied in with the whole
/// environment, is gone from a child started by `terminal` too.
fn scrubs_at(constructor: &str, terminal: &str) {
    assert_eq!(
        kept_at(constructor, Inherited::Clean, After::SetsNames, terminal),
        always_kept(&[LATE_SENTINEL]),
        "{constructor}: `{terminal}` must scrub reserved names set after construction and keep a late ordinary name"
    );
    assert_eq!(
        kept_at(constructor, Inherited::Reserved, After::CopiesEnvironment, terminal),
        always_kept(&[]),
        "{constructor}: `{terminal}` must scrub reserved names copied in with the whole environment"
    );
}

#[test]
fn the_reserved_names_are_these_two() {
    // Every other expectation in this file is built from the list, so a
    // change of the list would move the scrub and the expectation together.
    // The two names are pinned here as literals.
    assert_eq!(
        RESERVED_PROVIDER_ENV_NAMES,
        ["ANTHROPIC_API_KEY2", "OPENAI_API_KEY"]
    );
}

#[test]
fn the_ordinary_child_scrubs_at_spawn() {
    // Mutation that must make this red: `spawn` launches without the scrub.
    scrubs_at("ordinary", "spawn");
}

#[test]
fn the_ordinary_child_scrubs_at_output() {
    // Mutation that must make this red: `output` launches without the scrub.
    scrubs_at("ordinary", "output");
}

#[cfg(unix)]
#[test]
fn the_ordinary_child_scrubs_at_exec() {
    // Mutation that must make this red: `exec` replaces the process without
    // the scrub. The launcher execs the probe, so the probe is the launcher's
    // own process image with the command's environment.
    scrubs_at("ordinary", "exec");
}

#[test]
fn the_ordinary_tokio_child_scrubs_at_spawn() {
    // Mutation that must make this red: the Tokio `spawn` launches without
    // the scrub.
    scrubs_at("tokio", "spawn");
}

#[test]
fn the_ordinary_tokio_child_scrubs_at_output() {
    // Mutation that must make this red: the Tokio `output` launches without
    // the scrub.
    scrubs_at("tokio", "output");
}

#[test]
fn the_ordinary_tokio_child_keeps_all_but_the_reserved_names() {
    // Mutation that must make this red: the Tokio builder's scrub forgets
    // one reserved name, or its terminal operations stop scrubbing.
    ordinary_rows("tokio");
}

#[test]
fn the_replacement_daemon_keeps_its_parents_whole_environment() {
    // Mutation that must make this red: the daemon handoff is built as an
    // ordinary child, so the reserved names are scrubbed from it (the change
    // that was backed out on 11 November 2026).
    let every_inherited = always_kept(&RESERVED_PROVIDER_ENV_NAMES);
    assert_eq!(
        kept("replacement", Inherited::Reserved, After::Nothing),
        every_inherited,
        "replacement: the handoff must keep its parent's environment, the reserved names included"
    );
    assert_eq!(
        kept("replacement", Inherited::Clean, After::SetsNames),
        names(&probe_names()),
        "replacement: names set after construction must all reach the daemon"
    );
    assert_eq!(
        kept("replacement", Inherited::Reserved, After::CopiesEnvironment),
        every_inherited,
        "replacement: copying the environment in must change nothing"
    );
}

/// What the launcher does to its command after constructing it, as pairs to
/// set. Values are placeholders; no test reads one.
fn late_pairs(after: &str) -> Vec<(OsString, OsString)> {
    match after {
        "nothing" => Vec::new(),
        "sets-names" => RESERVED_PROVIDER_ENV_NAMES
            .iter()
            .copied()
            .chain([LATE_SENTINEL])
            .map(|name| (OsString::from(name), OsString::from("late")))
            .collect(),
        "copies-environment" => std::env::vars_os().collect(),
        other => panic!("unknown launcher step {other}"),
    }
}

/// The launcher: a process whose environment the test prepared. It builds
/// the probe's command with the constructor under test and runs it. It is a
/// no-op when the suite runs it as an ordinary test.
#[test]
fn launcher_helper() {
    if std::env::var_os(ROLE).as_deref() != Some(OsStr::new("launcher")) {
        return;
    }
    let executable = std::env::current_exe().expect("this test binary");
    let constructor = std::env::var(CONSTRUCTOR).expect("the constructor under test");
    let late = late_pairs(&std::env::var(AFTER).expect("the launcher's step"));
    let terminal = std::env::var(TERMINAL).expect("the launcher's terminal operation");
    let arguments = ["--exact", "probe_helper", "--nocapture"];
    let status: ExitStatus = match constructor.as_str() {
        "ordinary" => {
            let mut command = ordinary_child_command(&executable);
            command.args(arguments).envs(late).env(ROLE, "probe");
            match terminal.as_str() {
                "status" => command
                    .status()
                    .expect("run the probe as an ordinary child"),
                "spawn" => {
                    let mut child = command.spawn().expect("spawn the probe");
                    child.wait().expect("wait for the spawned probe")
                }
                "output" => {
                    let output = command.output().expect("run the probe for its output");
                    // The probe's line reaches the test through this process.
                    print!("{}", String::from_utf8_lossy(&output.stdout));
                    output.status
                }
                #[cfg(unix)]
                "exec" => panic!("exec returned: {}", command.exec()),
                other => panic!("unknown terminal operation {other}"),
            }
        }
        "tokio" => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime")
            .block_on(async {
                let mut command = ordinary_tokio_child_command(&executable);
                command.args(arguments).envs(late).env(ROLE, "probe");
                match terminal.as_str() {
                    "status" => command
                        .status()
                        .await
                        .expect("run the probe as an ordinary Tokio child"),
                    "spawn" => {
                        let mut child = command.spawn().expect("spawn the Tokio probe");
                        child
                            .wait()
                            .await
                            .expect("wait for the spawned Tokio probe")
                    }
                    "output" => {
                        let output = command
                            .output()
                            .await
                            .expect("run the Tokio probe for its output");
                        print!("{}", String::from_utf8_lossy(&output.stdout));
                        output.status
                    }
                    other => panic!("unknown Tokio terminal operation {other}"),
                }
            }),
        "replacement" => {
            // The handoff returns a standard command: its terminal
            // operations are the standard library's, so one is enough.
            assert_eq!(terminal, "status", "the handoff's rows use status");
            let mut command = replacement_daemon_command(&executable);
            command.args(arguments).envs(late).env(ROLE, "probe");
            command
                .status()
                .expect("run the probe as the daemon handoff")
        }
        other => panic!("unknown constructor {other}"),
    };
    assert!(status.success(), "the probe failed under {constructor}");
}

/// The probe: prints which probe names its environment holds, names only. A
/// no-op when the suite runs it as an ordinary test.
#[test]
fn probe_helper() {
    if std::env::var_os(ROLE).as_deref() != Some(OsStr::new("probe")) {
        return;
    }
    let present: Vec<&str> = probe_names()
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some())
        .collect();
    // The line starts on a line of its own, whatever the harness printed.
    println!("\n{KEYS}{}", present.join(","));
}
