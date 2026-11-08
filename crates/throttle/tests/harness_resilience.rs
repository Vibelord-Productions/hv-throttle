//! Ad hoc process proof using native-shaped JSONL fixtures, no daemon or
//! provider traffic. The Codex shapes are from the pinned exec_events.rs;
//! Claude uses documented print/stream-json init, assistant error and result.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use throttle::context::client::ClientSpec;
use throttle::context::types::Harness;
use throttle::harness_supervisor::{run, Phase, Receipt, SupervisedLaunch};
use tokio_util::sync::CancellationToken;

const NATIVE: &str = "0199a213-81c0-7800-8aa1-bbab2a035a53";
const PROMPT: &str = "literal $(touch SHOULD_NOT_EXIST) `secret fixture task`";

fn fixture(dir: &Path, harness: Harness, mode: &str) -> SupervisedLaunch {
    let binary = dir.join("native-client");
    std::fs::write(&binary, r#"#!/usr/bin/env python3
import json, os, pathlib, signal, sys, time
root = pathlib.Path(os.environ['HARNESS_FIXTURE_ROOT'])
counter = root / 'attempts'
attempt = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(attempt))
(root / ('argv-' + str(attempt))).write_text(json.dumps(sys.argv[1:]))
native = os.environ['HARNESS_FIXTURE_NATIVE']
mode = os.environ['HARNESS_FIXTURE_MODE']
def emit(v):
    print(json.dumps(v), flush=True)
if os.environ['HARNESS_FIXTURE_KIND'] == 'codex':
    if mode == 'no_identity':
        emit({'type':'turn.completed'})
        sys.exit(0)
    if mode == 'lock_conflict':
        # Plant the competing inode before any identity event can let the
        # supervisor attempt its hard-link alias.
        (root / 'owners').mkdir(parents=True, exist_ok=True)
        (root / 'owners' / ('codex-' + native + '.lock')).touch()
    emit({'type':'thread.started', 'thread_id':native})
    emit({'type':'turn.started'})
    if mode == 'lock_conflict':
        emit({'type':'turn.completed'})
        sys.exit(0)
    if mode == 'empty':
        sys.exit(0)
    if mode == 'cancelled':
        sys.exit(130)
    if mode == 'oversized':
        print('x' * (65536 + 1), flush=True)
    if mode == 'flood':
        for _ in range(512):
            emit({'type':'error','message':'x' * 8192})
        (root / 'drained').write_text('yes')
        while True: time.sleep(0.05)
    if mode == 'ambiguous':
        emit({'type':'item.started', 'item':{'id':'item_1','type':'command_execution','command':'fixture','status':'in_progress'}})
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == 'running':
        while True: time.sleep(0.05)
    if attempt == 1:
        emit({'type':'turn.failed', 'error':{'message':'Server is temporarily limiting requests (not your usage limit). Please try again.'}})
        if mode == 'exit_zero': sys.exit(0)
        os.kill(os.getpid(), signal.SIGKILL)
    emit({'type':'item.completed','item':{'id':'item_2','type':'agent_message','text':'complete'}})
    emit({'type':'turn.completed','usage':{'input_tokens':4,'output_tokens':1,'cached_input_tokens':0,'reasoning_output_tokens':0}})
else:
    emit({'type':'system','subtype':'init','session_id':native})
    if attempt == 1:
        emit({'type':'assistant','error':'rate_limit','message':{'content':[{'type':'text','text':'API error'}]}})
        emit({'type':'result','subtype':'error_during_execution','is_error':True,'session_id':native})
        os.kill(os.getpid(), signal.SIGKILL)
    emit({'type':'result','subtype':'success','is_error':False,'session_id':native,'result':'complete'})
"#).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    SupervisedLaunch {
        client: ClientSpec {
            harness,
            bin: binary,
            version: Some("fixture".into()),
        },
        root_args: vec![],
        env: vec![
            (
                "HARNESS_FIXTURE_ROOT".into(),
                dir.to_string_lossy().into_owned(),
            ),
            ("HARNESS_FIXTURE_NATIVE".into(), NATIVE.into()),
            ("HARNESS_FIXTURE_KIND".into(), harness.as_str().into()),
            ("HARNESS_FIXTURE_MODE".into(), mode.into()),
        ],
        cwd: dir.into(),
        state_dir: dir.join("owners"),
        run_id: uuid::Uuid::new_v4().to_string(),
        native_id: (harness == Harness::Claude).then(|| NATIVE.into()),
        resume_existing: false,
        prompt: PROMPT.into(),
        on_identity: None,
        before_spawn: None,
    }
}

async fn wait_receipt(path: &Path, phase: Phase) -> Receipt {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(bytes) = std::fs::read(path) {
                if let Ok(receipt) = serde_json::from_slice::<Receipt>(&bytes) {
                    if receipt.phase == phase {
                        break receipt;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("supervisor must publish the requested lifecycle phase")
}

#[tokio::test]
async fn native_capacity_terminal_then_process_crash_resumes_exact_codex_and_claude_sessions() {
    for harness in [Harness::Codex, Harness::Claude] {
        let dir = tempfile::tempdir().unwrap();
        let launch = fixture(dir.path(), harness, "capacity");
        let receipt_path = launch.state_dir.join(format!("{}.json", launch.run_id));
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            run(launch, CancellationToken::new()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, 0);
        let receipt = wait_receipt(&receipt_path, Phase::Completed).await;
        assert_eq!(receipt.generation, 2);
        assert_eq!(receipt.native_id.as_deref(), Some(NATIVE));
        let resumed: Vec<String> =
            serde_json::from_slice(&std::fs::read(dir.path().join("argv-2")).unwrap()).unwrap();
        assert!(resumed.iter().any(|arg| arg == NATIVE));
        assert!(resumed.iter().any(|arg| arg
            == if harness == Harness::Codex {
                "resume"
            } else {
                "--resume"
            }));
        assert!(!resumed.iter().any(|arg| arg == "--last"));
        assert!(!dir.path().join("SHOULD_NOT_EXIST").exists());
        let durable = std::fs::read_to_string(receipt_path).unwrap();
        assert!(!durable.contains(PROMPT));
        assert!(!durable.contains("API error"));
    }
}

#[tokio::test]
async fn ambiguous_tool_effect_keeps_supervisor_alive_without_duplicate_execution() {
    let dir = tempfile::tempdir().unwrap();
    let launch = fixture(dir.path(), Harness::Codex, "ambiguous");
    let path = launch.state_dir.join(format!("{}.json", launch.run_id));
    let cancelled = CancellationToken::new();
    let future = tokio::spawn(run(launch, cancelled.clone()));
    let receipt = wait_receipt(&path, Phase::AwaitingEvidence).await;
    assert!(receipt.output_or_effects_observed);
    assert_eq!(receipt.native_id.as_deref(), Some(NATIVE));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("attempts")).unwrap(),
        "1"
    );
    assert!(!future.is_finished());
    cancelled.cancel();
    assert_eq!(future.await.unwrap().unwrap(), 130);
}

#[tokio::test]
async fn one_native_session_has_one_child_and_cancellation_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let launch = fixture(dir.path(), Harness::Codex, "running");
    let path = launch.state_dir.join(format!("{}.json", launch.run_id));
    let cancelled = CancellationToken::new();
    let binary = launch.client.bin.clone();
    let state_dir = launch.state_dir.clone();
    let future = tokio::spawn(run(launch, cancelled.clone()));
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let receipt = wait_receipt(&path, Phase::Running).await;
            if receipt.native_id.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let duplicate = SupervisedLaunch {
        client: ClientSpec {
            harness: Harness::Codex,
            bin: binary,
            version: None,
        },
        root_args: vec![],
        env: vec![],
        cwd: dir.path().into(),
        state_dir,
        run_id: uuid::Uuid::new_v4().to_string(),
        native_id: Some(NATIVE.into()),
        resume_existing: true,
        prompt: "continue".into(),
        on_identity: None,
        before_spawn: None,
    };
    assert!(run(duplicate, CancellationToken::new())
        .await
        .unwrap_err()
        .to_string()
        .contains("already has an owner"));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("attempts")).unwrap(),
        "1"
    );
    cancelled.cancel();
    assert_eq!(future.await.unwrap().unwrap(), 130);
    assert!(wait_receipt(&path, Phase::Cancelled)
        .await
        .child_pid
        .is_none());
}

#[tokio::test]
async fn native_terminal_owns_recovery_even_when_the_client_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let launch = fixture(dir.path(), Harness::Codex, "exit_zero");
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(15),
            run(launch, CancellationToken::new())
        )
        .await
        .unwrap()
        .unwrap(),
        0
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("attempts")).unwrap(),
        "2"
    );
}

#[tokio::test]
async fn missing_terminal_and_oversized_events_never_authorize_replay() {
    for mode in ["empty", "oversized", "no_identity", "lock_conflict"] {
        let dir = tempfile::tempdir().unwrap();
        let launch = fixture(dir.path(), Harness::Codex, mode);
        let path = launch.state_dir.join(format!("{}.json", launch.run_id));
        let cancelled = CancellationToken::new();
        let future = tokio::spawn(run(launch, cancelled.clone()));
        let receipt = wait_receipt(&path, Phase::AwaitingEvidence).await;
        assert_eq!(receipt.generation, 1);
        assert!(!future.is_finished());
        if matches!(mode, "oversized" | "lock_conflict") {
            assert!(receipt.observation_gap);
        }
        cancelled.cancel();
        assert_eq!(future.await.unwrap().unwrap(), 130);
    }
}

// Invoked by the two tests below in a separate OS process. It does no work in
// the ordinary test invocation; only those parents supply its isolated root.
#[test]
fn supervisor_process_entry() {
    let Some(root) = std::env::var_os("THROTTLE_TEST_SUPERVISOR_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let mode = std::env::var("THROTTLE_TEST_SUPERVISOR_MODE").unwrap();
    let launch = fixture(&root, Harness::Codex, &mode);
    std::fs::write(root.join("run_id"), &launch.run_id).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let result = runtime.block_on(run(launch, CancellationToken::new()));
    assert_eq!(result.unwrap(), 130);
    // The parent deliberately leaves stdout blocked; bypass libtest printing.
    std::process::exit(0);
}

async fn process_supervisor(dir: &Path, mode: &str) -> (tokio::process::Child, Receipt) {
    let mut cmd = throttle_base::ordinary_tokio_child_command(std::env::current_exe().unwrap());
    cmd.args(["--exact", "supervisor_process_entry", "--nocapture"])
        .env("THROTTLE_TEST_SUPERVISOR_ROOT", dir)
        .env("THROTTLE_TEST_SUPERVISOR_MODE", mode)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let child = cmd.spawn().unwrap();
    let receipt = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(id) = std::fs::read_to_string(dir.join("run_id")) {
                let path = dir.join("owners").join(format!("{id}.json"));
                let r = wait_receipt(&path, Phase::Running).await;
                if r.native_id.is_some() {
                    break r;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    (child, receipt)
}

#[tokio::test]
async fn parent_death_cannot_release_a_live_childs_native_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (mut parent, receipt) = process_supervisor(dir.path(), "running").await;
    let child_pid = receipt.child_pid.unwrap() as i32;
    parent.kill().await.unwrap();
    assert_eq!(
        unsafe { libc::kill(child_pid, 0) },
        0,
        "the native child still lives"
    );
    let lock_path = dir
        .path()
        .join("owners")
        .join(format!("codex-{NATIVE}.lock"));
    use std::os::fd::AsRawFd;
    let lock = std::fs::File::open(&lock_path).unwrap();
    let result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    // Terminate only the isolated child created above, never discover by name.
    unsafe {
        libc::kill(-child_pid, libc::SIGKILL);
    }
    assert_eq!(result, -1, "parent death must not admit a duplicate child");
}

#[tokio::test]
async fn stalled_stdout_cannot_block_native_progress_or_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let (mut parent, receipt) = process_supervisor(dir.path(), "flood").await;
    // Keep parent's stdout open without reading it. The fixture exceeds both
    // pipe capacity and the bounded delivery queue before writing this marker.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !dir.path().join("drained").exists() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("stalled monitoring must not block child stdout drainage");
    unsafe {
        libc::kill(parent.id().unwrap() as i32, libc::SIGTERM);
    }
    let status = tokio::time::timeout(Duration::from_secs(15), parent.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    let path = dir
        .path()
        .join("owners")
        .join(format!("{}.json", receipt.run_id));
    assert!(wait_receipt(&path, Phase::Cancelled)
        .await
        .child_pid
        .is_none());
}

#[test]
fn token_lock_process_entry() {
    let Some(root) = std::env::var_os("THROTTLE_TEST_TOKEN_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let paths = throttle_base::product::RuntimePaths::from_roots(
        &throttle_base::product::PRODUCTION_IDENTITY,
        root.join("config"),
        root.join("data"),
    );
    let result = throttle_base::ManagedLocalClientTokens::establish_for(
        &throttle_base::product::PRODUCTION_IDENTITY,
        &paths,
    );
    if std::env::var_os("THROTTLE_TEST_TOKEN_BLOCKED").is_some() {
        let error = result.err().expect("held identity lock must time out");
        assert!(error.to_string().contains("install-identity lock busy"));
    } else {
        assert!(result.is_ok(), "released lock must recover normally");
    }
}

#[tokio::test]
async fn busy_install_identity_refuses_before_helper_deadline_then_recovers() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data/throttle");
    std::fs::create_dir_all(&data).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(data.join("install_id.lock"))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    for blocked in [true, false] {
        let mut command =
            throttle_base::ordinary_tokio_child_command(std::env::current_exe().unwrap());
        command
            .args(["--exact", "token_lock_process_entry"])
            .env("THROTTLE_TEST_TOKEN_ROOT", dir.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        if blocked {
            command.env("THROTTLE_TEST_TOKEN_BLOCKED", "1");
        }
        let mut child = command.spawn().unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("token helper must finish inside the native five-second deadline")
            .unwrap()
            .success());
        assert_eq!(
            data.join("install_id").exists(),
            !blocked,
            "lock timeout cannot publish an identity"
        );
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) }, 0);
    }
}
