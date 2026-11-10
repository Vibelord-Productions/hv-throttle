//! CP17: the actual local and remote sockets, a committed SQLite witness,
//! SIGKILL before dispatch, fresh-process replay, and a reordered twin.

#[path = "native_inference_route.rs"]
mod local;
#[path = "native_inference_remote.rs"]
mod remote;

use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

fn child(path: &str, root: &Path, mode: &str) -> Child {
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

fn finish(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "proof child: {status}");
            return;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("proof child timed out");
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
    let deadline = Instant::now() + Duration::from_secs(30);
    while !root.join("committed").exists() {
        assert!(
            process.try_wait().unwrap().is_none(),
            "child exited before commit"
        );
        if Instant::now() >= deadline {
            process.kill().unwrap();
            process.wait().unwrap();
            panic!("no commit acknowledgement");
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
    let deadline = Instant::now() + Duration::from_secs(30);
    while !root.path().join("listener_committed").exists() {
        assert!(
            process.try_wait().unwrap().is_none(),
            "child exited before listener commit"
        );
        if Instant::now() >= deadline {
            process.kill().unwrap();
            process.wait().unwrap();
            panic!("no listener commit acknowledgement");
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
