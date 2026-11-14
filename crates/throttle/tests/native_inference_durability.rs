//! CP17: the actual local and remote sockets, a committed SQLite witness,
//! SIGKILL before dispatch, fresh-process replay, and a reordered twin.
//! HV_TEST_CHILD_DEADLINE_SECS sets the child deadline once per process (default: 30 seconds).

// This harness composes the route and remote test files as modules so the
// durability detectors run against both ingress paths; each of those files
// declares its own `support/cp17_probe.rs` module for standalone use, so the
// duplicate load here is deliberate (clippy::duplicate_mod).
#![allow(clippy::duplicate_mod)]

#[path = "native_inference_route.rs"]
mod local;
#[path = "native_inference_remote.rs"]
mod remote;

use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

fn child(path: &str, root: &Path, mode: &str) -> Child {
    race_child(path, root, mode, None)
}

fn race_child(path: &str, root: &Path, mode: &str, racer: Option<&str>) -> Child {
    let mut command = throttle_base::ordinary_child_command(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            &format!("{path}::cp17_process_helper"),
            "--nocapture",
        ])
        .env("HV_CP17_ROOT", root)
        .env("HV_CP17_MODE", mode)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(racer) = racer {
        command.env("HV_CP17_RACER", racer);
    }
    if mode == "pause" {
        command.env("HV_CP17_PAUSE_AFTER_COMMIT", root.join("committed"));
    }
    if mode == "listener_pause" {
        command.env(
            "HV_CP17_PAUSE_AFTER_LISTENER_COMMIT",
            root.join("listener_committed"),
        );
    }
    if mode == "sabotage" {
        command.env("HV_CP17_SEAM", "dispatch_before_commit");
    }
    command.spawn().unwrap()
}

fn child_deadline() -> Duration {
    static DEADLINE: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *DEADLINE.get_or_init(|| {
        let seconds = match std::env::var("HV_TEST_CHILD_DEADLINE_SECS") {
            Ok(value) => value
                .parse::<u64>()
                .ok()
                .filter(|seconds| *seconds > 0)
                .expect("HV_TEST_CHILD_DEADLINE_SECS must be a positive integer of seconds"),
            Err(std::env::VarError::NotPresent) => 30,
            Err(std::env::VarError::NotUnicode(_)) => {
                panic!("HV_TEST_CHILD_DEADLINE_SECS must be a positive integer of seconds")
            }
        };
        Duration::from_secs(seconds)
    })
}

fn child_timed_out(label: &str, started: Instant, deadline: Duration) -> ! {
    panic!(
        "{label} after {:.1} s (deadline {} s, HV_TEST_CHILD_DEADLINE_SECS)",
        started.elapsed().as_secs_f64(),
        deadline.as_secs()
    );
}

fn finish(child: &mut Child) {
    let deadline = child_deadline();
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "proof child: {status}");
            return;
        }
        if started.elapsed() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            child_timed_out("proof child timed out", started, deadline);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn committed(root: &Path) -> bool {
    local::cp17_probe::committed(root)
}

fn assert_dispatch_followed_commit(root: &Path) {
    let observations = std::fs::read_to_string(root.join("calls")).unwrap();
    assert_eq!(
        observations, "committed\n",
        "CP17: the complete custody row must be committed before the provider receives the call"
    );
}

fn killed_after_commit(path: &str, root: &Path) {
    let mut process = child(path, root, "pause");
    let deadline = child_deadline();
    let started = Instant::now();
    while !root.join("committed").exists() {
        assert!(
            process.try_wait().unwrap().is_none(),
            "child exited before commit"
        );
        if started.elapsed() >= deadline {
            process.kill().unwrap();
            process.wait().unwrap();
            child_timed_out("no commit acknowledgement", started, deadline);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        committed(root),
        "independent reader sees the complete identity"
    );
    assert!(
        !root.join("calls").exists(),
        "zero model calls before the kill"
    );
    process.kill().unwrap(); // SIGKILL: no destructor, shutdown, or flush.
    process.wait().unwrap();
    assert!(committed(root), "the row survives process loss");
    assert!(!root.join("calls").exists());
    if path == "remote" {
        let connection = rusqlite::Connection::open(root.join("remote.sqlite")).unwrap();
        let count: i64 = connection.query_row(
            "SELECT count(*) FROM hv_inference_requests WHERE operation_id IS NOT NULL AND payload_digest IS NOT NULL",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 1, "the fallible remote writer committed too");
    }
}

#[test]
fn a_process_lost_between_commit_and_dispatch_leaves_the_row_and_no_model_call_local() {
    let root = tempfile::tempdir().unwrap();
    killed_after_commit("local", root.path());
}

#[test]
fn a_process_lost_between_commit_and_dispatch_leaves_the_row_and_no_model_call_remote() {
    let root = tempfile::tempdir().unwrap();
    killed_after_commit("remote", root.path());
}

// req: THR-FR-120
#[test]
fn a_fresh_process_answers_a_committed_operation_from_the_durable_record_without_dispatch() {
    for path in ["local", "remote"] {
        let root = tempfile::tempdir().unwrap();
        killed_after_commit(path, root.path());
        finish(&mut child(path, root.path(), "replay"));
        assert!(
            !root.path().join("calls").exists(),
            "replay and conflict make no model call"
        );
    }
}

// req: THR-FR-120
#[test]
fn a_failed_record_commit_refuses_typed_and_never_dispatches() {
    for path in ["local", "remote"] {
        let root = tempfile::tempdir().unwrap();
        finish(&mut child(path, root.path(), "fail"));
        let reply = std::fs::read_to_string(root.path().join("reply")).unwrap();
        assert!(reply.starts_with("503\n"));
        assert!(reply.contains("native_record_unavailable"));
        assert!(!root.path().join("calls").exists());
    }
}

// req: THR-FR-120
#[test]
fn production_dispatch_follows_the_acknowledged_commit() {
    for path in ["local", "remote"] {
        let root = tempfile::tempdir().unwrap();
        finish(&mut child(path, root.path(), "observe"));
        assert!(committed(root.path()));
        assert_dispatch_followed_commit(root.path());
    }
}

#[test]
fn a_process_lost_between_listener_record_and_daemon_claim_can_retry_without_duplicate_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let mut process = child("remote", root.path(), "listener_pause");
    let deadline = child_deadline();
    let started = Instant::now();
    while !root.path().join("listener_committed").exists() {
        assert!(
            process.try_wait().unwrap().is_none(),
            "child exited before listener commit"
        );
        if started.elapsed() >= deadline {
            process.kill().unwrap();
            process.wait().unwrap();
            child_timed_out("no listener commit acknowledgement", started, deadline);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let connection = rusqlite::Connection::open_with_flags(
        root.path().join("remote.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let rows: i64 = connection.query_row(
        "SELECT count(*) FROM hv_inference_requests WHERE operation_id IS NOT NULL AND payload_digest IS NOT NULL",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(rows, 1, "the listener sink committed");
    assert!(
        !committed(root.path()),
        "the daemon has not acknowledged custody"
    );
    assert!(!root.path().join("calls").exists());
    process.kill().unwrap();
    process.wait().unwrap();
    assert!(!committed(root.path()));
    assert!(!root.path().join("calls").exists());
    finish(&mut child("remote", root.path(), "observe"));
    assert!(committed(root.path()));
    assert_dispatch_followed_commit(root.path());
}

// req: THR-FR-120
#[test]
fn sabotage_dispatching_before_the_row_commit_turns_the_test_red() {
    for path in ["local", "remote"] {
        let root = tempfile::tempdir().unwrap();
        finish(&mut child(path, root.path(), "sabotage"));
        assert!(
            root.path().join("calls").exists(),
            "the actual pipeline dispatched"
        );
        assert!(
            committed(root.path()),
            "the sabotage performs its deferred commit after dispatch"
        );
        assert!(
            std::panic::catch_unwind(|| assert_dispatch_followed_commit(root.path())).is_err(),
            "the production detector must fail against the actual reorder"
        );
    }
}

#[test]
fn no_release_feature_enables_test_support() {
    let manifest: toml::Value = toml::from_str(include_str!("../Cargo.toml")).unwrap();
    let features = manifest["features"].as_table().unwrap();
    for (name, dependencies) in features {
        if name == "test-support" {
            continue;
        }
        for dependency in dependencies.as_array().unwrap() {
            assert_ne!(
                dependency.as_str(),
                Some("test-support"),
                "release feature {name}"
            );
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for directory in ["crates", "apps"] {
        for member in std::fs::read_dir(root.join(directory)).unwrap() {
            let path = member.unwrap().path().join("Cargo.toml");
            if path.exists() && path != Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml") {
                let text = std::fs::read_to_string(path).unwrap();
                let manifest: toml::Value = toml::from_str(&text).unwrap();
                if let Some(throttle) = manifest.get("dependencies").and_then(|d| d.get("throttle"))
                {
                    if let Some(features) = throttle.get("features").and_then(|f| f.as_array()) {
                        assert!(!features.iter().any(|f| f.as_str() == Some("test-support")));
                    }
                }
                if let Some(features) = manifest.get("features").and_then(|f| f.as_table()) {
                    for dependencies in features.values() {
                        assert!(!dependencies
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|f| f.as_str() == Some("throttle/test-support")));
                    }
                }
            }
        }
    }
}

fn await_proof(label: &str, ready: impl Fn() -> bool) {
    let deadline = child_deadline();
    let started = Instant::now();
    while !ready() {
        if started.elapsed() >= deadline {
            child_timed_out(&format!("timed out waiting for {label}"), started, deadline);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn child_deadline_reads_the_knob_and_reports_elapsed_time() {
    const PROBE: &str = "HV_TEST_CHILD_DEADLINE_PROBE";
    const KNOB: &str = "HV_TEST_CHILD_DEADLINE_SECS";
    if std::env::var_os(PROBE).is_none() {
        // Isolate the environment change and OnceLock from concurrent tests.
        let mut command = throttle_base::ordinary_child_command(std::env::current_exe().unwrap());
        let mut process = command
            .args([
                "--exact",
                "child_deadline_reads_the_knob_and_reports_elapsed_time",
            ])
            .env(PROBE, "1")
            .spawn()
            .unwrap();
        finish(&mut process);
        return;
    }

    struct ScopedEnv(Option<std::ffi::OsString>);
    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            match &self.0 {
                Some(value) => std::env::set_var(KNOB, value),
                None => std::env::remove_var(KNOB),
            }
        }
    }
    let _guard = ScopedEnv(std::env::var_os(KNOB));
    std::env::set_var(KNOB, "1");
    let panic = std::panic::catch_unwind(|| await_proof("never ready", || false)).unwrap_err();
    let message = panic.downcast_ref::<String>().unwrap();
    let elapsed = message
        .strip_prefix("timed out waiting for never ready after ")
        .unwrap()
        .strip_suffix(" s (deadline 1 s, HV_TEST_CHILD_DEADLINE_SECS)")
        .unwrap()
        .parse::<f64>()
        .unwrap();
    assert!(elapsed >= 1.0, "elapsed time: {message}");
}

fn custody_rows(root: &Path) -> i64 {
    let connection = rusqlite::Connection::open(root.join("state.sqlite")).unwrap();
    connection
        .query_row(
            "SELECT count(*) FROM hv_inference_requests WHERE route = 'served'
         AND outcome IS NULL AND payload_digest IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn dispatches(root: &Path) -> usize {
    std::fs::read_to_string(root.join("calls"))
        .unwrap_or_default()
        .lines()
        .count()
}

fn assert_one_live_custody(root: &Path) {
    assert_eq!(custody_rows(root), 1, "CP17 duplicate-custody detector");
    assert_eq!(dispatches(root), 1, "CP17 one provider observation");
}

fn race_proof(path: &str, sabotage: bool) {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    finish(&mut child(path, root, "prepare"));
    if sabotage {
        // Test fixture only. No daemon switch can disable the index.
        let connection = rusqlite::Connection::open(root.join("state.sqlite")).unwrap();
        connection
            .execute_batch(
                "DROP INDEX requests_live_operation_key;
             DROP INDEX requests_live_local_operation_key;",
            )
            .unwrap();
    }
    let mut left = race_child(path, root, "race", Some("left"));
    let mut right = race_child(path, root, "race", Some("right"));
    await_proof("both processes before INSERT", || {
        root.join("ready-left").exists() && root.join("ready-right").exists()
    });
    std::fs::write(root.join("race-go"), b"go").unwrap();
    await_proof("provider and competing claim", || {
        dispatches(root) >= 1
            && (root.join("reply-left").exists()
                || root.join("reply-right").exists()
                || dispatches(root) == 2)
    });
    let verdict = std::panic::catch_unwind(|| assert_one_live_custody(root));
    // Always release and reap both processes, including the sabotaged twin.
    std::fs::write(root.join("provider-release"), b"release").unwrap();
    finish(&mut left);
    finish(&mut right);
    if sabotage {
        assert!(
            verdict.is_err(),
            "the duplicate-custody detector must turn red"
        );
        assert_eq!(
            dispatches(root),
            2,
            "both sabotaged claims reached the provider"
        );
        return;
    }
    verdict.unwrap();
    let left = std::fs::read_to_string(root.join("reply-left")).unwrap();
    let right = std::fs::read_to_string(root.join("reply-right")).unwrap();
    let winner = match (left.starts_with("200\n"), right.starts_with("200\n")) {
        (true, false) => {
            assert!(right.starts_with("409\n") && right.contains("operation_in_custody"));
            "left"
        }
        (false, true) => {
            assert!(left.starts_with("409\n") && left.contains("operation_in_custody"));
            "right"
        }
        _ => panic!("exactly one process must acknowledge"),
    };
    assert_eq!(
        custody_rows(root),
        0,
        "known terminal outcome releases custody"
    );
    let connection = rusqlite::Connection::open(root.join("state.sqlite")).unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM hv_inference_requests WHERE payload_digest IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "no second custody row for the refused contender");
    std::fs::copy(
        root.join(format!("frame-{winner}.json")),
        root.join("frame.json"),
    )
    .unwrap();
    finish(&mut child(path, root, "observe"));
    assert_eq!(
        dispatches(root),
        2,
        "identical terminal retry dispatches once"
    );
    let distinct: i64 = connection.query_row("SELECT count(DISTINCT request_id) FROM hv_inference_requests WHERE payload_digest IS NOT NULL", [], |row| row.get(0)).unwrap();
    assert_eq!(distinct, 2, "the retry has a new request id");
    finish(&mut child(path, root, "terminal_conflict"));
    assert_eq!(
        dispatches(root),
        2,
        "different terminal digest never dispatches"
    );
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM hv_inference_requests WHERE payload_digest IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 2, "the conflict transaction rolls back its insert");
}

#[test]
fn two_daemon_processes_share_one_live_custody_per_operation() {
    for path in ["local", "remote"] {
        race_proof(path, false);
    }
}

#[test]
fn sabotage_dropping_the_unique_index_trips_the_duplicate_custody_detector() {
    for path in ["local", "remote"] {
        race_proof(path, true);
    }
}
