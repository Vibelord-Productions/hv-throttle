//! Incident-replay characterization of the 2026-07-16 storm (Phase 0 Task 6).
//!
//! Every replay runs OFFLINE / IN-PROCESS through
//! `throttle::proxy::create_app_with_state` (the `tests/load_harness.rs`
//! precedent): a real throttle app in front of an in-process mock upstream that
//! applies the fixture's `upstream_script` and counts every upstream hit. No
//! live provider, no real spend.
//!
//! These fixtures began by pinning broken production shapes: attempt
//! amplification, day-roll paid admission, stale readiness, zero delivered
//! goodput, hard-rejection cooldown, and inaccessible reserved capacity. A
//! containment change flips its named assertion and keeps the same incident
//! input as a regression detector; untouched `// PHASEn-FLIP:` markers still
//! name open containment work.
//!
//! `mod support;` is declared per the Phase 0 test convention (Task 5); the
//! replay harness itself is in-process, so it only borrows the scratch-dir
//! temp-path shape, never a spawned daemon.

mod support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use futures_util::StreamExt;
use reqwest::Client;
use serde::Deserialize;
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, ApiOverflowConfig, ClassifierConfig, Config, PoolConfig, PoolsConfig,
    ServerConfig, TrafficControlConfig,
};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::state::StateStore;

// ===========================================================================
// Fixture schema (serde over tests/fixtures/incidents/*.json)
// ===========================================================================

#[derive(Deserialize)]
struct IncidentFixture {
    #[allow(dead_code)]
    incident: String,
    #[serde(default)]
    accounts: u32,
    #[serde(default)]
    roots: u32,
    #[serde(default)]
    request_deadline_ms: u64,
    #[serde(default)]
    park_budget_ms: Option<u64>,
    #[serde(default)]
    burst_recovery_ms: u64,
    #[serde(default)]
    upstream_script: Vec<ScriptRule>,
    #[serde(default)]
    priority_accounts: Vec<String>,
    #[serde(default)]
    cool_non_reserve: bool,
    #[serde(default)]
    overflow: Option<OverflowSpec>,
    #[serde(default)]
    preload: Option<PreloadSpec>,
    expected_shape: Shape,
}

#[derive(Deserialize, Clone)]
struct ScriptRule {
    /// Descriptive ("all") — every rule matches every request.
    #[serde(rename = "match", default)]
    _match: String,
    /// Rule is active once elapsed >= after_ms; the LAST such rule wins.
    #[serde(default)]
    after_ms: u64,
    status: u16,
    #[serde(default)]
    retry_after_s: Option<u64>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: BodyMode,
}

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
enum BodyMode {
    #[default]
    JsonError,
    JsonOk,
    SseOk,
    SseStall,
}

#[derive(Deserialize)]
struct OverflowSpec {
    enabled: bool,
    account: String,
    daily_budget_usd: f64,
}

#[derive(Deserialize)]
struct PreloadSpec {
    account: String,
    day: String,
    api_cost_usd: f64,
}

#[derive(Deserialize, Default)]
struct Shape {
    #[serde(default)]
    client_error_status: u16,
    #[serde(default)]
    min_total_attempts: u64,
    #[serde(default)]
    completions: Option<u64>,
    #[allow(dead_code)]
    #[serde(default)]
    note: String,
}

/// Load a fixture by stem from `tests/fixtures/incidents/` (the
/// `tests/translate_golden.rs` `CARGO_MANIFEST_DIR`-relative pattern).
fn load_incident(name: &str) -> IncidentFixture {
    let path = format!(
        "{}/tests/fixtures/incidents/{}.json",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

// ===========================================================================
// In-process test server (mirrors tests/load_harness.rs)
// ===========================================================================

struct TestServer {
    addr: SocketAddr,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        Self {
            addr,
            _shutdown_tx: tx,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

// ===========================================================================
// Mock upstream: applies the fixture's upstream_script and counts every hit
// ===========================================================================

fn make_replay_upstream(
    rules: Vec<ScriptRule>,
    attempts: Arc<AtomicU64>,
    start: Instant,
) -> Router {
    let messages_rules = rules.clone();
    let messages_attempts = attempts.clone();
    Router::new()
        .route(
            "/v1/messages",
            post(move |req: Request| {
                replay_handler(
                    req,
                    messages_rules.clone(),
                    messages_attempts.clone(),
                    start,
                )
            }),
        )
        .route(
            "/v1/messages/count_tokens",
            post(|| async { axum::Json(serde_json::json!({ "input_tokens": 42 })) }),
        )
}

async fn replay_handler(
    _req: Request,
    rules: Vec<ScriptRule>,
    attempts: Arc<AtomicU64>,
    start: Instant,
) -> Response {
    attempts.fetch_add(1, Ordering::SeqCst);
    let elapsed = start.elapsed().as_millis() as u64;
    // The LAST rule whose window has opened (rules are ascending by after_ms).
    let rule = rules
        .iter()
        .rev()
        .find(|r| r.after_ms <= elapsed)
        .cloned()
        .unwrap_or_else(|| rules.last().cloned().expect("non-empty script"));
    build_response(&rule)
}

fn build_response(rule: &ScriptRule) -> Response {
    match rule.body {
        BodyMode::JsonOk => {
            let mut b = Response::builder()
                .status(rule.status)
                .header("content-type", "application/json");
            b = apply_headers(b, rule);
            b.body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "id": "msg_replay",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-test",
                    "content": [{ "type": "text", "text": "ok" }],
                    "stop_reason": "end_turn",
                    "usage": { "input_tokens": 4, "output_tokens": 4 }
                }))
                .unwrap(),
            ))
            .unwrap()
        }
        BodyMode::JsonError => {
            let mut b = Response::builder()
                .status(rule.status)
                .header("content-type", "application/json");
            b = apply_headers(b, rule);
            b.body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "type": "error",
                    "error": { "type": "rate_limit_error", "message": "replay" }
                }))
                .unwrap(),
            ))
            .unwrap()
        }
        BodyMode::SseOk => {
            let mut b = Response::builder()
                .status(rule.status)
                .header("content-type", "text/event-stream");
            b = apply_headers(b, rule);
            let body = async_stream::stream! {
                yield Ok::<_, std::io::Error>(bytes::Bytes::from_static(
                    b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_r\",\"usage\":{\"input_tokens\":4,\"output_tokens\":0}}}\n\n\
                      event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n\
                      event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":4}}\n\n\
                      event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
                ));
            };
            b.body(Body::from_stream(body)).unwrap()
        }
        BodyMode::SseStall => {
            let mut b = Response::builder()
                .status(rule.status)
                .header("content-type", "text/event-stream");
            b = apply_headers(b, rule);
            // Headers + message_start are delivered, then the provider stalls:
            // no content deltas, no usage, no stop — zero delivered goodput.
            let body = async_stream::stream! {
                yield Ok::<_, std::io::Error>(bytes::Bytes::from_static(
                    b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_stall\",\"usage\":{\"input_tokens\":4,\"output_tokens\":0}}}\n\n",
                ));
                // Bounded stall so the mock task terminates after the client's
                // idle-gap read window has already elapsed.
                tokio::time::sleep(Duration::from_secs(4)).await;
            };
            b.body(Body::from_stream(body)).unwrap()
        }
    }
}

fn apply_headers(
    mut builder: axum::http::response::Builder,
    rule: &ScriptRule,
) -> axum::http::response::Builder {
    if let Some(s) = rule.retry_after_s {
        builder = builder.header("retry-after", s.to_string());
    }
    for (k, v) in &rule.headers {
        builder = builder.header(k, v);
    }
    builder
}

// ===========================================================================
// Replay app: real throttle app in front of the mock, plus state handle
// ===========================================================================

struct Servers {
    _upstream: TestServer,
    _proxy: TestServer,
}

#[derive(Clone)]
struct ReplayApp {
    url: String,
    client: Client,
    completions: Arc<AtomicU64>,
    state: StateStore,
    _servers: Arc<Servers>,
}

impl ReplayApp {
    /// One non-streaming POST; returns the client-visible status. Counts 200s.
    async fn post(&self, trace: &str) -> u16 {
        let resp = self
            .client
            .post(format!("{}/v1/messages", self.url))
            .header("content-type", "application/json")
            .header("x-throttle-trace", trace)
            .body(request_body(false))
            .send()
            .await;
        match resp {
            Ok(r) => {
                let status = r.status().as_u16();
                let _ = r.bytes().await;
                if status == 200 {
                    self.completions.fetch_add(1, Ordering::SeqCst);
                }
                status
            }
            Err(_) => 0,
        }
    }

    async fn status(&self) -> serde_json::Value {
        self.client
            .get(format!("{}/status", self.url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

fn request_body(stream: bool) -> String {
    format!(
        r#"{{"model":"claude-test","max_tokens":16,"stream":{stream},"messages":[{{"role":"user","content":"hi"}}]}}"#
    )
}

fn oauth_account(name: &str) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: format!("tok-{name}"),
            refresh_token: "refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

fn replay_config(upstream_url: String, fx: &IncidentFixture) -> Config {
    let mut accounts: Vec<AccountConfig> = (0..fx.accounts)
        .map(|i| oauth_account(&format!("acct-{i}")))
        .collect();
    if let Some(ov) = &fx.overflow {
        if !accounts.iter().any(|a| a.name == ov.account) {
            accounts.push(oauth_account(&ov.account));
        }
    }

    // Short park budget by default (fast honest-429), overridable per fixture so
    // wake-resweep replays can ride the burst window inside a single request.
    let budget = fx.park_budget_ms.unwrap_or(500);
    let traffic = TrafficControlConfig {
        queue_capacity: 4096,
        queue_wait_ms: budget,
        subscription_wait_ms: 50,
        max_in_flight: 256,
        max_in_flight_per_trace: 256,
        ..TrafficControlConfig::default()
    };
    let mut pools = PoolsConfig::default();
    pools.claude = PoolConfig {
        traffic_control: traffic,
        priority_accounts: fx.priority_accounts.clone(),
        ..pools.claude
    };

    let api_overflow = match &fx.overflow {
        Some(ov) => ApiOverflowConfig {
            enabled: ov.enabled,
            account: Some(ov.account.clone()),
            daily_budget_usd: ov.daily_budget_usd,
            ..ApiOverflowConfig::default()
        },
        None => ApiOverflowConfig::default(),
    };

    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            burst_rpm_limit: 0,
            max_startup_wait_ms: budget,
            health_check_enabled: false,
            telemetry: false,
            request_timeout_secs: 30,
            stream_idle_timeout_secs: Some(30),
            ..ServerConfig::default()
        },
        accounts,
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow,
        schema_version: 1,
        pools,
        secrets: Default::default(),
        // Keep the advisory safety classifier out of the replay path entirely.
        classifier: ClassifierConfig {
            enabled: false,
            ..ClassifierConfig::default()
        },
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

fn build_state(fx: &IncidentFixture) -> StateStore {
    match &fx.preload {
        Some(p) => {
            let dir = std::env::temp_dir().join(format!(
                "incident-state-{}-{}",
                fx.incident,
                std::process::id()
            ));
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("state.json");
            // Write spend under a specific UTC day key (never today's) so the
            // rolled-day invisibility is exact and deterministic.
            let json = serde_json::json!({
                "per_account_daily": {
                    p.account.clone(): {
                        p.day.clone(): {
                            "input_tokens": 0,
                            "output_tokens": 0,
                            "api_cost_usd": p.api_cost_usd
                        }
                    }
                }
            });
            std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
            StateStore::load(&path)
        }
        None => StateStore::new_empty(),
    }
}

async fn spawn_replay_app(fx: &IncidentFixture) -> (ReplayApp, Arc<AtomicU64>) {
    let attempts = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let rules = if fx.upstream_script.is_empty() {
        vec![ScriptRule {
            _match: String::new(),
            after_ms: 0,
            status: 200,
            retry_after_s: None,
            headers: HashMap::new(),
            body: BodyMode::JsonOk,
        }]
    } else {
        fx.upstream_script.clone()
    };
    let upstream = TestServer::start(make_replay_upstream(rules, attempts.clone(), start)).await;

    let state = build_state(fx);
    if fx.cool_non_reserve {
        for i in 0..fx.accounts {
            let name = format!("acct-{i}");
            if !fx.priority_accounts.contains(&name) {
                // Account-level cooldown well past any replay's park budget.
                state.set_cooldown(&name, 60_000);
            }
        }
    }

    let cfg = replay_config(upstream.url(), fx);
    let (app, _creds, _tel) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    // VIBE-3916: the pool port (and the combined app's `/status`) serves only
    // the Claude pool's managed client token, presented as managed clients do.
    let mut managed = reqwest::header::HeaderMap::new();
    managed.insert(
        "x-api-key",
        reqwest::header::HeaderValue::from_str(
            &isolated_install_identity::managed_local_client_token("claude"),
        )
        .expect("a managed token is a header value"),
    );
    let client = Client::builder()
        .default_headers(managed)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    let replay = ReplayApp {
        url: proxy.url(),
        client,
        completions: Arc::new(AtomicU64::new(0)),
        state,
        _servers: Arc::new(Servers {
            _upstream: upstream,
            _proxy: proxy,
        }),
    };
    (replay, attempts)
}

async fn drive_root(app: ReplayApp, root: u32, deadline_ms: u64) -> u16 {
    let deadline = Instant::now() + Duration::from_millis(deadline_ms);
    let trace = format!("incident/root-{root}");
    let mut last = app.post(&trace).await;
    while Instant::now() < deadline {
        last = app.post(&trace).await;
    }
    last
}

async fn completions_observed(app: &ReplayApp) -> u64 {
    app.completions.load(Ordering::SeqCst)
}

// ===========================================================================
// 1. Storm — attempt amplification far above intent
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storm_replay_reproduces_attempt_amplification_shape() {
    let fx = load_incident("2026-07-16-storm");
    let (proxy, attempts) = spawn_replay_app(&fx).await;
    let mut handles = vec![];
    for root in 0..fx.roots {
        handles.push(tokio::spawn(drive_root(
            proxy.clone(),
            root,
            fx.request_deadline_ms,
        )));
    }
    let results = futures_util::future::join_all(handles).await;
    let n = attempts.load(Ordering::SeqCst);
    eprintln!("[storm] total upstream attempts = {n}");
    // PHASE1-FLIP (N6): the monotonic never-reset per-request attempt budget caps
    // each root's sweep, so total upstream attempts stay <= roots *
    // max_upstream_attempts instead of amplifying across every tried-clear re-sweep.
    let max_upstream_attempts = TrafficControlConfig::default().max_upstream_attempts as u64;
    let bound = fx.roots as u64 * max_upstream_attempts;
    assert!(
        n <= bound,
        "storm amplified past the attempt bound ({n} attempts > {bound} = roots*max_upstream_attempts)"
    );
    for r in results {
        assert_eq!(r.unwrap(), fx.expected_shape.client_error_status);
    }
    assert_eq!(
        completions_observed(&proxy).await,
        fx.expected_shape.completions.unwrap_or(0)
    );
}

// ===========================================================================
// 2. Cooldown wake — the tried-clear re-sweep re-attempts the whole fleet
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cooldown_wake_replay_resweeps_fleet() {
    let fx = load_incident("2026-07-16-cooldown-wake");
    let (proxy, attempts) = spawn_replay_app(&fx).await;
    let status = drive_root(proxy.clone(), 0, fx.request_deadline_ms).await;
    let n = attempts.load(Ordering::SeqCst);
    eprintln!("[cooldown-wake] attempts = {n}, final status = {status}");
    // PHASE1-FLIP (N6): the monotonic never-reset per-request attempt budget bounds
    // the tried-clear re-sweep, so the wake re-attempts at most max_upstream_attempts
    // times instead of re-sweeping the whole fleet unboundedly.
    let max_upstream_attempts = TrafficControlConfig::default().max_upstream_attempts as u64;
    assert!(
        n <= max_upstream_attempts,
        "wake re-sweep exceeded the attempt bound ({n} attempts > {max_upstream_attempts} = max_upstream_attempts)"
    );
    assert!(
        n >= fx.expected_shape.min_total_attempts,
        "re-sweep amplification below the pinned floor ({n})"
    );
    // Once the burst window lifts, a re-swept account serves the request.
    assert_eq!(status, fx.expected_shape.client_error_status);
    assert!(completions_observed(&proxy).await >= 1);
}

// ===========================================================================
// 2b. Class-agnostic attempt bound — the monotonic per-request budget is NOT a
//     per-PriorityClass budget (a per-class budget would let a priority lane
//     storm). Bootstrap, interactive, and the gateway tiers (normal/background,
//     the classes a Manual Swarm grant yields) each terminate at the identical
//     cap: exactly max_upstream_attempts forwards.
// ===========================================================================

/// Drive ONE request against a fresh all-429 app under a chosen PriorityClass and
/// return `(client_status, client_retry_after_s, upstream_attempts)`.
/// `priority_header` sets the
/// `x-throttle-priority: bootstrap-v1` compatibility marker; `override_class`
/// plants retired flow-priority residue (`normal`/`background`) directly in the
/// shared state store. The test proves neither input changes the attempt budget.
async fn drive_one_class(
    fx: &IncidentFixture,
    trace: &str,
    priority_header: Option<&str>,
    override_class: Option<&str>,
) -> (u16, Option<u64>, u64) {
    let (proxy, attempts) = spawn_replay_app(fx).await;
    if let Some(class) = override_class {
        proxy.state.set_flow_priority(trace, Some(class));
    }
    let mut req = proxy
        .client
        .post(format!("{}/v1/messages", proxy.url))
        .header("content-type", "application/json")
        .header("x-throttle-trace", trace)
        .body(request_body(false));
    if let Some(header) = priority_header {
        req = req.header("x-throttle-priority", header);
    }
    let resp = req.send().await.expect("class-agnostic request send");
    let status = resp.status().as_u16();
    let retry_after_s = resp
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let _ = resp.bytes().await;
    (status, retry_after_s, attempts.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attempt_budget_is_class_agnostic() {
    let fx = load_incident("2026-07-16-class-agnostic");
    let max = TrafficControlConfig::default().max_upstream_attempts as u64;

    // Each PriorityClass drives ONE request against the same all-429 pool.
    let (s_interactive, ra_interactive, n_interactive) =
        drive_one_class(&fx, "class/interactive", None, None).await;
    let (s_bootstrap, ra_bootstrap, n_bootstrap) =
        drive_one_class(&fx, "class/bootstrap", Some("bootstrap-v1"), None).await;
    let (s_normal, ra_normal, n_normal) =
        drive_one_class(&fx, "class/normal", None, Some("normal")).await;
    let (s_background, ra_background, n_background) =
        drive_one_class(&fx, "class/background", None, Some("background")).await;
    eprintln!(
        "[class-agnostic] interactive={n_interactive} bootstrap={n_bootstrap} normal={n_normal} background={n_background} (max={max})"
    );

    // Every class terminates at or below the fixed bound...
    for (label, status, retry_after_s, n) in [
        ("interactive", s_interactive, ra_interactive, n_interactive),
        ("bootstrap", s_bootstrap, ra_bootstrap, n_bootstrap),
        ("normal", s_normal, ra_normal, n_normal),
        ("background", s_background, ra_background, n_background),
    ] {
        assert_eq!(status, 429, "{label} flow should exhaust to an honest 429");
        assert_eq!(
            retry_after_s,
            Some(5),
            "{label} flow must carry the exact local N6 Retry-After fallback"
        );
        assert!(
            n <= max,
            "{label} flow exceeded the attempt bound ({n} forwards > {max} = max_upstream_attempts)"
        );
    }

    // ...and the cap is IDENTICAL regardless of class: the counter is a single
    // per-request `usize` gated on max_upstream_attempts, never partitioned per
    // PriorityClass. A per-class budget (which would let a priority lane storm)
    // would make these diverge.
    assert_eq!(
        n_bootstrap, n_interactive,
        "bootstrap cap must equal interactive cap (no per-class budget)"
    );
    assert_eq!(
        n_normal, n_interactive,
        "normal (gateway) cap must equal interactive cap (no per-class budget)"
    );
    assert_eq!(
        n_background, n_interactive,
        "background (gateway) cap must equal interactive cap (no per-class budget)"
    );
    assert_eq!(
        n_interactive, max,
        "each class must reach exactly max_upstream_attempts forwards before the bound fires"
    );
}

// ===========================================================================
// 3. Paid over target — authorization-day gate blocks across the UTC roll
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paid_over_target_replay_blocks_across_authorization_day_boundary() {
    let fx = load_incident("2026-07-16-paid-over-target");
    let ov = fx.overflow.as_ref().expect("overflow spec");
    let acct = &ov.account;

    // Pick an authorization-day offset that places "now" in the PREVIOUS UTC
    // calendar day. Spend recorded under that prior-UTC key is then the CURRENT
    // authorization day and must stay VISIBLE to the gate — the exact window the
    // raw-UTC key leaked (A2 $1,109 double-spend).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let secs_into_utc_day = (now % 86_400) as i64;
    // now + offset lands ~1h before today's UTC midnight => previous UTC day.
    let offset = -(secs_into_utc_day + 3_600);
    let auth_key = throttle::state::budget_day_key_for(now, offset);
    // The authorization-day label must differ from raw UTC today: this is exactly
    // the cross-boundary condition the bug mis-handled.
    assert_ne!(
        auth_key,
        throttle::state::budget_day_key_for(now, 0),
        "test setup must straddle a UTC day boundary"
    );

    // Preload $1109 spend under the prior-UTC == current-authorization-day key.
    let dir = std::env::temp_dir().join(format!("incident-paid-{}-{}", std::process::id(), now));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let json = serde_json::json!({
        "per_account_daily": { acct.clone(): { auth_key.clone(): {
            "input_tokens": 0, "output_tokens": 0, "api_cost_usd": 1109.0
        }}}
    });
    std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();

    let state = StateStore::load(&path);
    state.set_budget_day_offset_secs(offset);

    let spent_today = state.account_spend_today_usd(acct);
    let reserved_today = state.reserved_today_usd(acct);
    eprintln!(
        "[paid-over-target] auth_day={auth_key} spend=${spent_today} reserved=${reserved_today} budget=${}",
        ov.daily_budget_usd
    );
    // PHASE1-FLIP (N9/A2): the prior-UTC-day spend is the current authorization
    // day, so it is VISIBLE and the gate blocks — replacing the "silently admitted
    // across the UTC roll" assertion.
    assert!(
        spent_today + reserved_today >= ov.daily_budget_usd,
        "authorization-day spend leaked across the UTC boundary (spent ${spent_today} + reserved ${reserved_today} < budget ${})",
        ov.daily_budget_usd
    );
    // The exact gate the paid lane uses (proxy.rs `api_lane_usable`): with the
    // authorization-day key, $1109 is visible, so a fresh reservation is refused.
    let reservation = state.reserve_budget(acct, 5.0, ov.daily_budget_usd);
    assert!(
        reservation.is_none(),
        "paid request admitted across the authorization-day boundary — double-spend not contained"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ===========================================================================
// 4. Stale readiness — apparent_free stays > 0 while every request 429s
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_readiness_reports_free_while_rejecting() {
    let fx = load_incident("2026-07-16-stale-readiness");
    let (proxy, _attempts) = spawn_replay_app(&fx).await;
    // One request sweeps every account: each 429 cools only the (account,
    // family) bucket, so all lanes for this family are now rejecting.
    let first = proxy.post("incident/stale").await;
    assert_eq!(first, fx.expected_shape.client_error_status);
    // A second request confirms every lane still 429s this family.
    let second = proxy.post("incident/stale").await;
    assert_eq!(second, fx.expected_shape.client_error_status);

    let status = proxy.status().await;
    let apparent_free = status["apparent_free"].as_u64().unwrap();
    eprintln!("[stale-readiness] apparent_free = {apparent_free} while requests 429");
    // PHASE3-FLIP: readiness must reflect rejection evidence (typed-observation
    // phase, NOT Phase 1 — a grep-driven Phase 1 flip pass must skip this).
    assert!(
        apparent_free > 0,
        "readiness already reflects rejection evidence — apparent_free went to 0"
    );
}

// ===========================================================================
// 5. Zero goodput — 200 + headers delivered, then the stream stalls
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_goodput_replay_streams_headers_then_stalls() {
    let fx = load_incident("2026-07-16-zero-goodput");
    let (proxy, _attempts) = spawn_replay_app(&fx).await;

    let resp = proxy
        .client
        .post(format!("{}/v1/messages", proxy.url))
        .header("content-type", "application/json")
        .header("x-throttle-trace", "incident/zero-goodput")
        .body(request_body(true))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    assert_eq!(status, fx.expected_shape.client_error_status);

    // Read the stream until it goes idle (the stall) — collecting whatever the
    // client actually received inside the idle-gap window.
    let mut stream = resp.bytes_stream();
    let mut received: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(1500), stream.next()).await {
            Ok(Some(Ok(chunk))) => received.extend_from_slice(&chunk),
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => break, // idle-gap elapsed — the stall
        }
    }
    let text = String::from_utf8_lossy(&received);
    eprintln!(
        "[zero-goodput] delivered {} bytes; has message_start={}, has content_block_delta={}",
        received.len(),
        text.contains("message_start"),
        text.contains("content_block_delta")
    );
    // PHASE3-FLIP: AttemptObservation must record partial/zero delivery
    // distinctly. Present shape: headers + message_start arrive, but zero output
    // tokens are delivered inside the idle window — invisible as a failure.
    assert!(
        text.contains("message_start"),
        "headers/message_start were not delivered — stream shape changed"
    );
    assert!(
        !text.contains("content_block_delta"),
        "output tokens were delivered — the stall no longer looks like a success"
    );
}

// ===========================================================================
// 6. Hard rejection — codex 429 classify + clamp + stagger (N5)
// ===========================================================================

/// A codex account whose upstream is the reject mock. Codex applies its 429
/// cooldown ACCOUNT-WIDE (unlike Claude's per-family bench), so recovery is read
/// off `is_available` rather than a model bucket.
fn codex_oauth_account(name: &str, upstream_url: String) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        plan_type: "plus".into(),
        provider: Provider::OpenAI,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: format!("tok-{name}"),
            refresh_token: "refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: Some("workspace".into()),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream_url),
        model: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

/// Codex upstream that 429s every request with a huge `retry-after`, counting
/// hits. Under the pre-N5 arm the raw header parked the account ~24h.
fn codex_reject_upstream(attempts: Arc<AtomicU64>, retry_after_s: u64) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |_req: Request| {
            let attempts = attempts.clone();
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(429)
                    .header("content-type", "application/json")
                    .header("retry-after", retry_after_s.to_string())
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "type": "error",
                            "error": { "type": "rate_limit_error", "message": "replay" }
                        }))
                        .unwrap(),
                    ))
                    .unwrap()
            }
        }),
    )
}

/// A codex-pool replay config with a short park budget (fast honest-429).
fn codex_replay_config(accounts: Vec<AccountConfig>) -> Config {
    let traffic = TrafficControlConfig {
        queue_capacity: 4096,
        queue_wait_ms: 500,
        subscription_wait_ms: 50,
        max_in_flight: 256,
        max_in_flight_per_trace: 256,
        ..TrafficControlConfig::default()
    };
    let mut pools = PoolsConfig::default();
    pools.codex = PoolConfig {
        traffic_control: traffic,
        ..pools.codex
    };
    Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            burst_rpm_limit: 0,
            max_startup_wait_ms: 500,
            health_check_enabled: false,
            telemetry: false,
            request_timeout_secs: 30,
            stream_idle_timeout_secs: Some(30),
            ..ServerConfig::default()
        },
        accounts,
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: ApiOverflowConfig::default(),
        schema_version: 1,
        pools,
        secrets: Default::default(),
        classifier: ClassifierConfig {
            enabled: false,
            ..ClassifierConfig::default()
        },
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hard_rejection_replay_clamps_and_staggers_codex_429() {
    // Flipped hard-rejection replay (N5). BEFORE containment the codex 429 arm
    // applied the raw Retry-After account-wide
    // (`set_cooldown(parse_retry_after_ms().unwrap_or(5000))`), so
    // `retry-after: 86400` parked the account for 24h and a bare exhausted 429
    // re-stormed at a flat 5s. AFTER: the codex 429 routes through
    // `compute_429_cooldown_ms` — the same classify + clamp + stagger Claude
    // already uses — so a burst 429's cooldown is clamped to the 15s ceiling
    // (+bounded jitter to stagger simultaneous wakes) and every account
    // re-enters rotation within the burst window instead of being lost for a day.
    let fx = load_incident("2026-07-16-hard-rejection");
    let retry_after_s = fx.upstream_script[0].retry_after_s.unwrap_or(86_400);
    let attempts = Arc::new(AtomicU64::new(0));
    let upstream = TestServer::start(codex_reject_upstream(attempts.clone(), retry_after_s)).await;

    let accounts: Vec<AccountConfig> = (0..fx.accounts)
        .map(|i| codex_oauth_account(&format!("codex-{i}"), upstream.url()))
        .collect();
    assert!(
        accounts.len() >= 2,
        "need >=2 codex accounts to observe cooldown staggering"
    );
    let cfg = codex_replay_config(accounts);
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    // Epoch-ms reference (matches now_ms()) captured just before the sweep, so we
    // can bound each account's cooldown deadline.
    let before = epoch_ms();
    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-5-codex","stream":true,"input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        fx.expected_shape.client_error_status,
        "every codex account 429'd, so the client sees a graceful 429"
    );
    let _ = resp.bytes().await;
    assert!(
        attempts.load(Ordering::SeqCst) >= 1,
        "the sweep must have hit the codex upstream"
    );

    // CLAMPED: each account-wide codex cooldown is the burst ceiling (<=15s) plus
    // bounded jitter (<3s) — NOT the raw 24h Retry-After. Under the pre-N5 arm the
    // deadline was `before + 86_400_000` (24h), which this bound rejects. The 2s
    // slack absorbs the sweep's own execution time between `before` and the 429.
    const BURST_CEILING_MS: u64 = 15_000;
    const JITTER_MAX_MS: u64 = 3_000;
    const EXEC_SLACK_MS: u64 = 2_000;
    let states = state.account_states();
    for i in 0..fx.accounts {
        let name = format!("codex-{i}");
        let until = states.get(&name).map(|s| s.cooldown_until_ms).unwrap_or(0);
        assert!(
            until > before,
            "{name} must be cooled after its 429 (deadline {until} <= before {before})"
        );
        let remaining = until.saturating_sub(before);
        assert!(
            remaining <= BURST_CEILING_MS + JITTER_MAX_MS + EXEC_SLACK_MS,
            "{name} codex 429 cooldown must be clamped to the burst ceiling, got {remaining}ms \
             (raw retry-after was {retry_after_s}s = 24h under the pre-N5 arm)"
        );
    }

    // NOT LOST FOR A DAY: at least one account re-enters rotation within the burst
    // window. The raw 24h retry-after would have kept every lane out for a day.
    let deadline = Instant::now() + Duration::from_millis(fx.burst_recovery_ms.max(1));
    let mut recovered = false;
    while Instant::now() < deadline {
        if (0..fx.accounts).any(|i| state.is_available(&format!("codex-{i}"))) {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        recovered,
        "no codex account re-entered rotation within the burst window — the raw retry-after was not clamped"
    );
}

// ===========================================================================
// 7. Former reserve — every eligible account serves the shared pool
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inaccessible_reserve_replay_now_uses_former_reserve_capacity() {
    let fx = load_incident("2026-07-16-inaccessible-reserve");
    let (proxy, attempts) = spawn_replay_app(&fx).await;

    // Every historically ordinary account is cooling, so the success can come
    // only from an account listed in the retired priority_accounts field.
    for former_reserve in &fx.priority_accounts {
        assert!(
            proxy.state.is_available(former_reserve),
            "former reserve {former_reserve} must begin eligible"
        );
    }
    let status = proxy.post("incident/non-priority").await;
    assert_eq!(status, fx.expected_shape.client_error_status);

    let n = attempts.load(Ordering::SeqCst);
    eprintln!("[inaccessible-reserve] upstream attempts = {n} (former reserve served shared flow)");
    // PHASE6-CLOSED: the static reserve is dispatch-inert. The planted cooling
    // state makes this non-vacuous: one and only one former-reserve upstream
    // attempt must complete the request.
    assert_eq!(
        n, 1,
        "shared flow must use exactly one formerly reserved account"
    );
}
