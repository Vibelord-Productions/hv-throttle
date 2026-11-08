#![cfg(target_os = "linux")]
mod support;
use support::SpawnedDaemon;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_daemon_boots_reports_identity_and_survives_kill9_restart() {
    let mut d = SpawnedDaemon::spawn("lifecycle").await;
    let h = d.health().await;
    assert_eq!(h["status"], "ok");
    assert_eq!(h["version"], env!("CARGO_PKG_VERSION"));
    assert!(h["commit"].is_string()); // Task 2 identity on a REAL binary
    d.kill9();
    d.respawn().await;
    let h2 = d.health().await;
    assert_eq!(h2["status"], "ok");
    // Restart restored the same identity generation, not a reset daemon state dir
    assert_eq!(h2["commit"], h["commit"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_drains_and_exits_zero() {
    let mut d = SpawnedDaemon::spawn("drain").await;
    d.sigterm();
    let status = d.wait_exit(std::time::Duration::from_secs(10)).await;
    assert!(
        status.success(),
        "graceful shutdown must exit 0, got {status:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawned_daemon_never_touches_global_routing() {
    // Hash ONLY the managed ANTHROPIC_BASE_URL value from the real settings,
    // never the whole file/mtime — unrelated writers must not flake this gate.
    let before = support::managed_base_url_hash();
    let mut d = SpawnedDaemon::spawn("no-global").await;
    let _ = d.health().await;
    d.kill9();
    d.respawn().await;
    let _ = d.health().await;
    assert_eq!(
        support::managed_base_url_hash(),
        before,
        "a scratch daemon changed the operator's managed ANTHROPIC_BASE_URL"
    );
}
