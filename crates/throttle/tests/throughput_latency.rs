//! Live actor and accepted-connection proofs for throughput/latency hardening.
//! All listeners are scratch loopback listeners; daemon work uses the common
//! isolated HOME/XDG and loopback-egress audited fixture. This is sqlite,heavy.
mod support;

use axum::{
    body::Body,
    extract::Request,
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use throttle::{
    config::{AccountConfig, Config, ServerConfig},
    credential::Credential,
    provider::Provider,
    proxy::{health_check_loop, Runtime},
    request_lifecycle::RequestLifecycle,
    state::StateStore,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};
use tokio_util::sync::CancellationToken;

fn config(accounts: Vec<AccountConfig>) -> Config {
    Config {
        schema_version: 5,
        server: ServerConfig {
            health_check_enabled: true,
            health_check_interval_secs: 1,
            health_check_timeout_secs: 1,
            telemetry: false,
            ..Default::default()
        },
        accounts,
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}
fn account(name: &str, upstream: &str) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        provider: Provider::AnthropicApi,
        plan_type: "fixture".into(),
        credential: Some(Credential::Apikey { key: name.into() }),
        broker_lease: None,
        upstream_url: Some(upstream.into()),
        model: None,
        team_id: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
    }
}

#[tokio::test]
async fn real_health_actor_capacity_is_not_health_failure_and_only_success_recovers() {
    let counts = Arc::new([
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ]);
    let fixture_counts = counts.clone();
    let app = Router::new().route(
        "/v1/messages",
        post(move |req: Request| {
            let counts = fixture_counts.clone();
            async move {
                assert!(req.headers().get("x-api-key").is_none());
                let key = req
                    .headers()
                    .get("authorization")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .strip_prefix("Bearer ")
                    .unwrap();
                let index = match key {
                    "capacity" => 0,
                    "legacy" => 1,
                    "server" => 2,
                    "success" => 3,
                    _ => panic!("unexpected fixture key"),
                };
                counts[index].fetch_add(1, Ordering::SeqCst);
                let body = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
                let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(value["model"], "claude-haiku-4-5-20251001");
                let status = match index {
                    0 | 1 => 429,
                    2 => 503,
                    _ => 200,
                };
                Response::builder()
                    .status(status)
                    .header("retry-after", "0")
                    .body(Body::from("{}"))
                    .unwrap()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let stop = CancellationToken::new();
    let upstream_stop = stop.clone();
    let upstream = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(upstream_stop.cancelled_owned())
            .await
            .unwrap();
    });
    let state = StateStore::new_empty();
    state.record_health_check_failure("legacy", 1);
    state.record_health_check_failure("success", 1);
    state.set_model_cooldown_staggered("capacity", "fable", 60_000);
    let cfg = config(
        ["capacity", "legacy", "server", "success"]
            .map(|name| account(name, &url))
            .into(),
    );
    let actor = tokio::spawn(health_check_loop(
        Arc::new(cfg),
        state.clone(),
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(Runtime::new()),
        stop.clone(),
    ));
    tokio::time::timeout(Duration::from_secs(45), async {
        while counts[0].load(Ordering::SeqCst) < 3
            || counts[1].load(Ordering::SeqCst) < 3
            || !state.is_health_check_failed("server")
            || state.is_health_check_failed("success")
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("health actor must exercise repeated 429, 5xx and successful recovery");
    stop.cancel();
    actor.await.unwrap();
    upstream.await.unwrap();
    assert!(!state.is_health_check_failed("capacity"));
    assert_eq!(state.health_check_info("capacity").1, 0);
    assert!(
        state.is_health_check_failed("legacy"),
        "429 cannot clear a prior unhealthy verdict"
    );
    assert_eq!(state.health_check_info("legacy").1, 0);
    assert!(
        state.is_health_check_failed("server"),
        "genuine server errors retain the failure threshold"
    );
    assert!(!state.is_health_check_failed("success"));
    let accounts = state.account_states();
    assert!(accounts["capacity"]
        .model_cooldown_until_ms
        .contains_key("haiku"));
    assert!(accounts["capacity"].model_cooldown_until_ms["fable"] > throttle::state::now_ms_pub());
}

struct DropWitness(Arc<AtomicBool>);
impl Drop for DropWitness {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn shutdown_cancels_partial_headers_pending_handler_and_stalled_consumer() {
    let handler_dropped = Arc::new(AtomicBool::new(false));
    let body_dropped = Arc::new(AtomicBool::new(false));
    let handler_flag = handler_dropped.clone();
    let body_flag = body_dropped.clone();
    let app = Router::new()
        .route("/handler", get(move || { let flag = handler_flag.clone(); async move { let _guard = DropWitness(flag); std::future::pending::<Response>().await } }))
        .route("/body", get(move || { let flag = body_flag.clone(); async move {
            let guard = DropWitness(flag);
            let stream = async_stream::stream! { let _guard = guard; loop { yield Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; 256 * 1024])); tokio::task::yield_now().await; } };
            Body::from_stream(stream).into_response()
        } }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let lifecycle = RequestLifecycle::new(
        stop.clone(),
        Duration::from_millis(150),
        Duration::from_secs(30),
    );
    let deadline = tokio::spawn({
        let lifecycle = lifecycle.clone();
        async move { lifecycle.drive_deadline().await }
    });
    let server = tokio::spawn(throttle::request_lifecycle::serve(
        listener,
        app,
        lifecycle.clone(),
    ));
    let mut header_socket = TcpStream::connect(address).await.unwrap();
    header_socket
        .write_all(b"GET /handler HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    let mut handler_socket = TcpStream::connect(address).await.unwrap();
    handler_socket
        .write_all(b"GET /handler HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut body_socket = TcpStream::connect(address).await.unwrap();
    body_socket
        .write_all(b"GET /body HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut chunk = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(2), body_socket.read(&mut chunk))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while lifecycle.active() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!handler_dropped.load(Ordering::SeqCst));
    assert!(!body_dropped.load(Ordering::SeqCst));
    // Keep all three clients alive, and consume no more of the large stream.
    let started = Instant::now();
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("accepted sockets must actively close despite the stalled consumer")
        .unwrap()
        .unwrap();
    lifecycle.drain_requests().await;
    deadline.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(handler_dropped.load(Ordering::SeqCst));
    assert!(body_dropped.load(Ordering::SeqCst));
    assert_eq!(lifecycle.active(), 0);
    drop((header_socket, handler_socket, body_socket));
}

/// The real daemon, sent SIGTERM while a request's body is stalled, cuts that
/// body at its own drain deadline and exits by itself inside the supervisor's
/// horizon.
///
/// The horizon is 6 s. The product's rule (`active_drain_grace`) puts the
/// deadline at the horizon less min(5 s, a third of it): 4 s here. That
/// leaves 2 s for the work after the deadline (cancelling the request,
/// joining the servers and the background actors, the process's exit).
/// At production's default horizon of 30 s the same rule leaves 5 s, so this
/// test stays stricter than the product's budget. An earlier 1.5 s horizon
/// left 0.5 s. The work took 125 to 240 ms with the test alone, and 0.6 to
/// 1.35 s under the whole all-features leg, which made the test red on loaded
/// workers without any fault (known-red row 14). The plants
/// (drain-horizon-sabotage.sh) show that a tail past 2 s, and a deadline
/// that never fires, still fail this test by name.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn real_daemon_sigterm_cancels_a_stalled_inbound_body_inside_supervisor_budget() {
    const SUPERVISOR_BUDGET: Duration = Duration::from_secs(6);
    // The daemon's own drain deadline, by the product's rule (its configured
    // drain deadline is the default 45 s).
    let grace =
        throttle::request_lifecycle::active_drain_grace(Duration::from_secs(45), SUPERVISOR_BUDGET);
    let mut daemon = support::SpawnedDaemon::spawn_with_opts(
        "throughput-drain",
        std::path::Path::new(cargo_bin_exe_throttle()),
        support::SpawnOptions {
            extra_env: vec![(
                "THROTTLE_SUPERVISOR_DRAIN_TIMEOUT_MS".into(),
                SUPERVISOR_BUDGET.as_millis().to_string(),
            )],
            clear_env: true,
            ..Default::default()
        },
    )
    .await;
    let token = daemon.control_token();
    let mut socket = TcpStream::connect(("127.0.0.1", daemon.pool_port()))
        .await
        .unwrap();
    let head = format!("POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nx-api-key: {token}\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n{{");
    socket.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    daemon.sigterm();
    // A bound well past the horizon, so an exit past the horizon is read by
    // the horizon assert below and not as a hang.
    let status = daemon.wait_exit(Duration::from_secs(10)).await;
    let elapsed = started.elapsed();
    let log = std::fs::read_to_string(daemon.log_path()).unwrap();
    // The daemon log from the SIGTERM on, with its times, for a failure to
    // name its own last step.
    let lines: Vec<&str> = log.lines().collect();
    let from = lines
        .iter()
        .position(|line| line.contains("SIGTERM"))
        .unwrap_or(lines.len().saturating_sub(40));
    let shutdown = lines[from..].join("\n");
    assert!(
        status.success(),
        "daemon must exit after cancellation cleanup, not a hard kill\n{shutdown}"
    );
    assert!(
        elapsed < SUPERVISOR_BUDGET,
        "daemon drain {elapsed:?} must fit the configured supervisor horizon {SUPERVISOR_BUDGET:?}\n{shutdown}"
    );
    assert!(
        elapsed + Duration::from_millis(100) >= grace,
        "daemon drain {elapsed:?} ended before its deadline {grace:?}: the stalled body must be held \
         until the deadline cuts it\n{shutdown}"
    );
    assert!(
        log.contains("shutdown drain deadline"),
        "the active deadline must actually fire\n{shutdown}"
    );
    drop(socket);
}

#[tokio::test]
async fn shutdown_cancels_http2_handler_descendants_and_joins_request_leases() {
    let dropped = Arc::new(AtomicBool::new(false));
    let flag = dropped.clone();
    let app = Router::new().route(
        "/pending",
        get(move || {
            let flag = flag.clone();
            async move {
                let _guard = DropWitness(flag);
                std::future::pending::<Response>().await
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/pending", listener.local_addr().unwrap());
    let stop = CancellationToken::new();
    let lifecycle = RequestLifecycle::new(
        stop.clone(),
        Duration::from_millis(100),
        Duration::from_secs(30),
    );
    // No external deadline driver: the listener owns its child deadline too.
    let server = tokio::spawn(throttle::request_lifecycle::serve(
        listener,
        app,
        lifecycle.clone(),
    ));
    let request = tokio::spawn(async move {
        reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while lifecycle.active() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), lifecycle.drain_requests())
        .await
        .unwrap();
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(lifecycle.active(), 0);
    assert!(tokio::time::timeout(Duration::from_secs(1), request)
        .await
        .unwrap()
        .unwrap()
        .is_err());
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
