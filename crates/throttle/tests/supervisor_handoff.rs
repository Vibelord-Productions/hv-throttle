#![cfg(target_os = "linux")]
//! Phase Z2a supervisor handoff gates (docs/architecture/throttle-scaling-and-restarts.md
//! §4): a REAL supervised daemon on ephemeral ports, driven through a live
//! upgrade handoff.
//!
//! Three gates:
//!   1. `supervised_handoff_serializes_children_and_retains_listeners` — the
//!      old child is fully gone before the replacement is spawned, the daemon
//!      child pid really changes, and the supervisor-owned pool/control sockets
//!      remain connectable while no child is accepting. HTTP requests are made
//!      before and after, not during: stop-first handoff is not request-continuous.
//!   2. `readiness_sabotage_fails_after_old_child_stops` — a child that never
//!      emits its ready byte (debug-only `supervisor-ready.off` switch) is
//!      killed after the old child has already stopped, and the supervisor
//!      exits non-zero. There is deliberately no false fallback claim.
//!   3. `supervisor_death_leaves_child_serving` — SIGKILL the supervisor; the
//!      orphaned daemon child keeps answering health AND proxying requests.

mod support;

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use support::{SpawnOptions, SpawnedDaemon};

async fn spawn_supervised(name: &str, ready_timeout_ms: &str) -> SpawnedDaemon {
    SpawnedDaemon::spawn_with_opts(
        name,
        Path::new(cargo_bin_exe_throttle()),
        SpawnOptions {
            extra_args: vec!["--supervised".to_owned()],
            extra_env: vec![
                (
                    "THROTTLE_SUPERVISOR_READY_TIMEOUT_MS".to_owned(),
                    ready_timeout_ms.to_owned(),
                ),
                (
                    "THROTTLE_SUPERVISOR_DRAIN_TIMEOUT_MS".to_owned(),
                    "10000".to_owned(),
                ),
            ],
            // Open the per-account governor wide: a fresh handoff child
            // otherwise cold-starts at initial_rpm_per_account = 10 and
            // stretches the request loop to seconds — AIMD pacing is the
            // governor's behavior, not the socket handoff's, and it is not
            // what these gates measure.
            extra_claude_pool_toml: Some(
                "[pools.claude.traffic_control]\ninitial_rpm_per_account = 100000\nmax_rpm_per_account = 100000\n"
                    .to_owned(),
            ),
            ..SpawnOptions::default()
        },
    )
    .await
}

/// All daemon children parented by `supervisor_pid`. `setsid` changes the
/// session, not the ppid, so `pgrep -P` remains an exact ownership query.
fn daemon_child_pids(supervisor_pid: u32) -> Vec<u32> {
    let out = std::process::Command::new("pgrep")
        .args(["-P", &supervisor_pid.to_string()])
        .output()
        .ok();
    out.map(|out| {
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect()
    })
    .unwrap_or_default()
}

/// The supervisor's sole daemon child, or `None` while the stop-first handoff
/// has no child (or if a regression briefly creates more than one).
fn daemon_child_pid(supervisor_pid: u32) -> Option<u32> {
    match daemon_child_pids(supervisor_pid).as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn signal(pid: u32, sig: &str) {
    let _ = std::process::Command::new("kill")
        .args([sig, &pid.to_string()])
        .status();
}

fn log_contains(d: &SpawnedDaemon, marker: &str) -> bool {
    std::fs::read_to_string(d.log_path())
        .map(|s| s.contains(marker))
        .unwrap_or(false)
}

/// Sample child cardinality during a handoff. The ordered lifecycle log is the
/// deterministic proof; this sampler is a second live-process detector that
/// fails on the old implementation's seconds-long two-child readiness window.
fn start_child_sampler(
    supervisor_pid: u32,
    stop: Arc<AtomicBool>,
    max_children: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            max_children.fetch_max(
                daemon_child_pids(supervisor_pid).len() as u64,
                Ordering::Relaxed,
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    })
}

/// One real non-streamed `/v1/messages` request through the pool port,
/// presenting the pool's managed client token as a managed client does
/// (VIBE-3916: a pool port without a remote key serves only that token).
async fn one_pool_request(
    client: &reqwest::Client,
    pool_url: &str,
    token: &str,
) -> Result<(), String> {
    let resp = client
        .post(format!("{pool_url}/v1/messages"))
        .header("x-api-key", token)
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .body(
            r#"{"model":"claude-sonnet-4-5","max_tokens":32,
               "messages":[{"role":"user","content":"hi"}]}"#,
        )
        .send()
        .await
        .map_err(|e| {
            // Unwrap the full source chain — "error sending request" alone
            // hides whether this was a connect refusal, a reset, or a timeout.
            let mut chain = format!("{e}");
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                chain.push_str(&format!(" <- {s}"));
                src = s.source();
            }
            chain
        })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("status {status}"));
    }
    resp.bytes().await.map_err(|e| format!("body: {e}"))?;
    Ok(())
}

/// Hammer `port` with bare TCP connects until `stop` flips, counting failures.
/// This is the "the listen socket never refused a connection" detector.
fn start_connector(
    port: u16,
    stop: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    failures: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while !stop.load(Ordering::Relaxed) {
            attempts.fetch_add(1, Ordering::Relaxed);
            match tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            {
                Ok(Ok(_stream)) => {}
                _ => {
                    failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
}

/// Best-effort reaper for daemon children a failed assertion might orphan
/// (they are `setsid`'d, so nothing else will ever signal them). Sweeps both
/// explicitly tracked pids and whatever is still a child of the supervisor.
struct OrphanGuard {
    supervisor_pid: u32,
    tracked: std::sync::Mutex<Vec<u32>>,
}

impl OrphanGuard {
    fn new(supervisor_pid: u32) -> Self {
        Self {
            supervisor_pid,
            tracked: std::sync::Mutex::new(Vec::new()),
        }
    }
    fn track(&self, pid: u32) {
        self.tracked.lock().unwrap().push(pid);
    }
    fn clear(&self) {
        self.tracked.lock().unwrap().clear();
    }
}

impl Drop for OrphanGuard {
    fn drop(&mut self) {
        for pid in self.tracked.lock().unwrap().iter() {
            signal(*pid, "-KILL");
        }
        // Mid-handoff a panic can leave an UNtracked new child behind.
        let out = std::process::Command::new("pgrep")
            .args(["-P", &self.supervisor_pid.to_string()])
            .output();
        if let Ok(out) = out {
            for pid in String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .filter_map(|s| s.parse::<u32>().ok())
            {
                signal(pid, "-KILL");
            }
        }
    }
}

/// Client for the strict before/after request checks. Keep-alive pooling is
/// disabled so the post-handoff request cannot accidentally reuse a connection
/// owned by the old child. No HTTP request is asserted during handoff: the
/// supervisor retains the listen socket, but a request may wait while there is
/// no accepting child.
fn request_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(0)
        .build()
        .unwrap()
}

/// Clean supervised shutdown: SIGTERM the supervisor, which forwards it to the
/// daemon child and exits once the child is gone.
async fn shutdown_supervised(d: &mut SpawnedDaemon, child_pid: u32) {
    d.sigterm();
    let status = d.wait_exit(Duration::from_secs(30)).await;
    assert!(
        status.success(),
        "supervisor must exit 0 on SIGTERM, got {status:?}"
    );
    let gone = support::wait_for(
        || (!pid_alive(child_pid)).then_some(()),
        Duration::from_secs(15),
    );
    assert!(
        gone.is_some(),
        "daemon child {child_pid} must exit on supervisor shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervised_handoff_serializes_children_and_retains_listeners() {
    let mut d = spawn_supervised("sup-handoff", "20000").await;
    let sup_pid = d.pid();
    let old_child = support::wait_for(|| daemon_child_pid(sup_pid), Duration::from_secs(15))
        .expect("supervisor spawned a daemon child");
    let guard = OrphanGuard::new(sup_pid);
    guard.track(old_child);

    // The request loop fires far faster than the legacy per-account burst
    // bench (10 RPM) tolerates; pacing would stretch requests to seconds and
    // confound the zero-error assertion with governor behavior that is not
    // the handoff's doing (same override the Phase-7 harness uses).
    d.disable_burst_pacing().await;

    let client = request_client();
    let token = d.pool_token("claude");

    // Baseline: requests succeed BEFORE the handoff.
    one_pool_request(&client, &d.pool_url(), &token)
        .await
        .expect("baseline request before handoff");

    // Connector loops on BOTH sockets prove the supervisor retains its bound
    // listeners while the old child exits and before the replacement starts.
    // This is TCP acceptability only, not an HTTP latency/continuity claim.
    let stop = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicU64::new(0));
    let failures = Arc::new(AtomicU64::new(0));
    // The already-observed baseline child makes the cardinality assertion
    // non-vacuous even if the sampler thread starts during the zero-child gap.
    let max_children = Arc::new(AtomicU64::new(1));
    let c1 = start_connector(
        d.pool_port(),
        stop.clone(),
        attempts.clone(),
        failures.clone(),
    );
    let c2 = start_connector(
        d.control_port(),
        stop.clone(),
        attempts.clone(),
        failures.clone(),
    );
    let child_sampler = start_child_sampler(sup_pid, stop.clone(), max_children.clone());

    // Trigger the upgrade handoff.
    signal(sup_pid, "-USR1");

    let completed = support::wait_for(
        || log_contains(&d, "handoff complete").then_some(()),
        Duration::from_secs(60),
    );
    assert!(
        completed.is_some(),
        "handoff never completed\n{}",
        std::fs::read_to_string(d.log_path()).unwrap_or_default()
    );

    stop.store(true, Ordering::Relaxed);
    let _ = c1.await;
    let _ = c2.await;
    let _ = child_sampler.join();

    assert!(
        attempts.load(Ordering::Relaxed) > 10,
        "connector loop barely ran ({} attempts) — the zero-failure assertion would be vacuous",
        attempts.load(Ordering::Relaxed)
    );
    assert_eq!(
        failures.load(Ordering::Relaxed),
        0,
        "listen sockets refused connections during handoff"
    );
    assert_eq!(
        max_children.load(Ordering::Relaxed),
        1,
        "handoff must never have two daemon children (and therefore two process writers)"
    );

    // Prove the handoff actually happened (a no-op cannot pass): exactly one
    // NEW daemon child, and the old one is gone.
    let new_child = support::wait_for(
        || daemon_child_pid(sup_pid).filter(|pid| *pid != old_child),
        Duration::from_secs(15),
    )
    .expect("a new daemon child replaced the old one");
    guard.track(new_child);
    let old_gone = support::wait_for(
        || (!pid_alive(old_child)).then_some(()),
        Duration::from_secs(15),
    );
    assert!(
        old_gone.is_some(),
        "old child {old_child} still alive after handoff"
    );

    // Deterministic ordering proof: the log is emitted immediately after
    // wait/reap and immediately after spawn. Swapping spawn before reap makes
    // these markers reverse and this gate red, independently of sampling.
    let log = std::fs::read_to_string(d.log_path()).unwrap_or_default();
    let stopped_marker = format!("old child pid {old_child} fully stopped and reaped");
    let spawned_marker = format!("spawned replacement child pid {new_child}");
    let ready_marker = format!("replacement child pid {new_child} ready; handoff complete");
    let stopped_at = log.find(&stopped_marker).expect("old-reaped marker");
    let spawned_at = log.find(&spawned_marker).expect("replacement-spawn marker");
    let ready_at = log.find(&ready_marker).expect("replacement-ready marker");
    assert!(
        stopped_at < spawned_at && spawned_at < ready_at,
        "required lifecycle is old reaped -> replacement spawned -> replacement ready\n{log}"
    );

    // AFTER the handoff: strict application-level success.
    for _ in 0..3 {
        one_pool_request(&client, &d.pool_url(), &token)
            .await
            .expect("request after handoff complete");
    }

    shutdown_supervised(&mut d, new_child).await;
    guard.clear();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_sabotage_fails_after_old_child_stops() {
    // Short ready timeout so the sabotaged replacement fails quickly.
    let mut d = spawn_supervised("sup-sabotage", "4000").await;
    let sup_pid = d.pid();
    let old_child = support::wait_for(|| daemon_child_pid(sup_pid), Duration::from_secs(15))
        .expect("supervisor spawned a daemon child");
    let guard = OrphanGuard::new(sup_pid);
    guard.track(old_child);

    let client = request_client();
    let token = d.pool_token("claude");
    one_pool_request(&client, &d.pool_url(), &token)
        .await
        .expect("baseline request");

    // Arm the sabotage: the NEXT child's ready byte is suppressed (debug-only
    // `supervisor-ready.off` switch in src/supervisor.rs::notify_ready).
    let switch = d.data_dir().join("supervisor-ready.off");
    std::fs::write(&switch, b"off").unwrap();

    signal(sup_pid, "-USR1");
    let failed = support::wait_for(
        || log_contains(&d, "handoff failed after old child stopped").then_some(()),
        Duration::from_secs(30),
    );
    assert!(
        failed.is_some(),
        "a replacement that never becomes ready must fail the stop-first handoff\n{}",
        std::fs::read_to_string(d.log_path()).unwrap_or_default()
    );

    // The old child was deliberately stopped BEFORE the sabotaged replacement
    // was spawned. There is no fallback process to claim is still serving.
    let old_gone = support::wait_for(
        || (!pid_alive(old_child)).then_some(()),
        Duration::from_secs(15),
    );
    assert!(old_gone.is_some(), "old child must be gone before failure");

    // The replacement is killed/reaped and the supervisor exits non-zero. This
    // is an honest outage/failure signal, not the previous false fallback.
    std::fs::remove_file(&switch).unwrap();
    let status = d.wait_exit(Duration::from_secs(30)).await;
    assert!(
        !status.success(),
        "failed replacement readiness must make the supervisor exit non-zero"
    );
    let children_gone = support::wait_for(
        || daemon_child_pids(sup_pid).is_empty().then_some(()),
        Duration::from_secs(15),
    );
    assert!(
        children_gone.is_some(),
        "the failed replacement must be killed and reaped"
    );
    guard.clear();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_death_leaves_child_serving() {
    let mut d = spawn_supervised("sup-death", "20000").await;
    let sup_pid = d.pid();
    let child = support::wait_for(|| daemon_child_pid(sup_pid), Duration::from_secs(15))
        .expect("supervisor spawned a daemon child");
    let guard = OrphanGuard::new(sup_pid);
    guard.track(child);

    // SIGKILL the supervisor: no signal cascade may reach the child.
    d.kill9();

    let client = request_client();
    let token = d.pool_token("claude");
    assert!(pid_alive(child), "daemon child died with its supervisor");
    let health = d.health().await;
    assert_eq!(health["status"], "ok", "orphaned child must answer /health");
    one_pool_request(&client, &d.pool_url(), &token)
        .await
        .expect("orphaned child must keep proxying requests");

    // Cleanup: the orphan honors a direct SIGTERM (its own flush path).
    signal(child, "-TERM");
    let gone = support::wait_for(
        || (!pid_alive(child)).then_some(()),
        Duration::from_secs(15),
    );
    assert!(gone.is_some(), "orphaned child {child} ignored SIGTERM");
    guard.clear();
}

/// `CARGO_BIN_EXE_throttle` resolved once to an absolute path. Cargo already
/// hands an absolute path (this is then a no-op); Bazel hands one relative to
/// the runfiles root the test starts in (tools/bazel/rust_tests.bzl), which a
/// child spawned with `current_dir(...)` would resolve against its own
/// directory.
#[allow(dead_code)]
fn cargo_bin_exe_throttle() -> &'static str {
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        std::fs::canonicalize(env!("CARGO_BIN_EXE_throttle"))
            .expect("CARGO_BIN_EXE_throttle names the built binary")
            .into_os_string()
            .into_string()
            .expect("the binary's path is UTF-8")
    })
}
