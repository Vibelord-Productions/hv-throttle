//! Serve-loop characterization tests — pin the CURRENT request serve-loop
//! behavior of both dialects (`AnthropicDialect::serve` / `CodexDialect::serve`
//! in `src/proxy.rs`) so the arch #1/#2 "lift the core loop into shared stages"
//! rewrite can be proven behavior-preserving.
//!
//! Where the pre-existing `proxy_anthropic_characterization.rs` /
//! `characterization_codex.rs` files pin the happy paths and byte-transparency,
//! this file pins the DECISION branches of the two serve() bodies that the
//! refactor collapses into one pipeline:
//!
//!   * the status-code ladder cooldown DECISIONS (kind + duration): burst 429
//!     (short bench), exhausted 429 (cooled to window reset), 529, 403,
//!     near-cap 7d guard (on a 200), overage-disabled exhaustion (on a 200),
//!     API-key 401, and the Anthropic 400 long-context self-heal ladder;
//!   * account selection + exclusion-set failover growth;
//!   * overflow spill + budget reservation + over-budget rejection;
//!   * warm-start graduation;
//!   * the honest-429 shape (429 + Retry-After + rate_limit_error body) at both
//!     construction sites (Anthropic + Codex).
//!
//! Every assertion is an OBSERVABLE outcome (client status/body/headers, which
//! account served via the injected bearer, or `/status` cooldown/health state).
//! The cooldown MATH is pinned as-is — a refactor that changes any duration
//! here is a regression, not a test to loosen.
//!
//! Self-contained harness (each tests/ file is its own crate): a real axum
//! upstream on a TcpListener behind the real throttle app, exercised over TCP.

#[path = "support/provider_fixtures.rs"]
mod provider_fixtures;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use reqwest::Client;
use serde_json::json;
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, ApiOverflowConfig, Config, PoolsConfig, RoutingStrategy, ServerConfig,
};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::state::{RateLimitInfo, StateStore};

// ---------------------------------------------------------------------------
// Test server + capture harness (mirrors tests/integration.rs)
// ---------------------------------------------------------------------------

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

#[derive(Clone)]
struct CapturedRequest {
    headers: reqwest::header::HeaderMap,
    body: Bytes,
    uri: String,
}

#[derive(Clone, Default)]
struct Captures {
    inner: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl Captures {
    fn push(&self, r: CapturedRequest) {
        self.inner.lock().unwrap().push(r);
    }
    fn get(&self, i: usize) -> CapturedRequest {
        self.inner.lock().unwrap()[i].clone()
    }
    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
    fn auth(&self, i: usize) -> String {
        self.header(i, "authorization")
    }
    fn header(&self, i: usize, name: &str) -> String {
        self.get(i)
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    }
}

fn to_reqwest_headers(h: &axum::http::HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in h.iter() {
        if let (Ok(n), Ok(v)) = (
            reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out.insert(n, v);
        }
    }
    out
}

/// Programmable upstream: records every request and delegates the reply to a
/// per-test closure keyed on (bearer token, global call index). Lets a single
/// mock model "account A poisoned, account B healthy" so a serve-loop decision
/// can be observed end-to-end.
type Responder = Arc<dyn Fn(String, usize) -> Response + Send + Sync>;

fn programmable_upstream(caps: Captures, route: &str, responder: Responder) -> Router {
    let calls = Arc::new(AtomicUsize::new(0));
    Router::new().route(
        route,
        post(move |req: Request| {
            let caps = caps.clone();
            let calls = calls.clone();
            let responder = responder.clone();
            async move {
                let (parts, body) = req.into_parts();
                let auth = parts
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let beta = parts
                    .headers
                    .get("anthropic-beta")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let mut headers = to_reqwest_headers(&parts.headers);
                // Preserve the (already-copied) beta header explicitly for clarity.
                if !beta.is_empty() {
                    if let Ok(v) = reqwest::header::HeaderValue::from_str(&beta) {
                        headers.insert("anthropic-beta", v);
                    }
                }
                caps.push(CapturedRequest {
                    headers,
                    body,
                    uri: parts.uri.to_string(),
                });
                let idx = calls.fetch_add(1, Ordering::SeqCst);
                responder(auth, idx)
            }
        }),
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

const TOKEN_A: &str = "serveloop-token-A";
const TOKEN_B: &str = "serveloop-token-B";

fn oauth_account(name: &str, token: &str) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: token.into(),
            refresh_token: "serveloop-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

fn apikey_account(name: &str, key: &str, upstream_url: Option<String>) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "api-overflow".into(),
        provider: Provider::AnthropicApi,
        credential: Some(Credential::Apikey { key: key.into() }),
        broker_lease: None,
        upstream_url,
        model: None,
    }
}

/// Base Anthropic config: carousel ordering (deterministic acct-1-first),
/// short parking budget + timeout so the honest-429/failover paths resolve in
/// well under a second instead of riding out cooldowns for ~90s.
fn base_cfg(upstream_url: String, accounts: Vec<AccountConfig>) -> Config {
    let mut pools = PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 1_200;
    pools.codex.traffic_control.queue_wait_ms = 1_200;
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Carousel,
            request_timeout_secs: 2,
            max_startup_wait_ms: 0,
            ..ServerConfig::default()
        },
        accounts,
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 1,
        pools,
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

fn ok_json() -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "id": "msg_ok",
                "type": "message",
                "role": "assistant",
                "model": "claude-fable-5",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 1, "output_tokens": 1}
            }))
            .unwrap(),
        ))
        .unwrap()
}

fn fable_5_1_ok_json() -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "id": "msg_fable_5_1_ok",
                "type": "message",
                "role": "assistant",
                "model": "claude-fable-5-1",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {
                    "input_tokens": 2,
                    "cache_read_input_tokens": 1_000,
                    "cache_creation_input_tokens": 1_000,
                    "output_tokens": 1,
                }
            }))
            .unwrap(),
        ))
        .unwrap()
}

async fn post_messages(client: &Client, proxy: &TestServer) -> reqwest::Response {
    post_messages_model(client, proxy, "claude-fable-5").await
}

async fn post_messages_model(
    client: &Client,
    proxy: &TestServer,
    model: &str,
) -> reqwest::Response {
    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": model,
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hi"}],
        }))
        .send()
        .await
        .unwrap()
}

async fn status_json(client: &Client, proxy: &TestServer) -> serde_json::Value {
    client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn ready_json(
    client: &Client,
    proxy: &TestServer,
) -> (reqwest::StatusCode, serde_json::Value) {
    let response = client
        .get(format!("{}/ready", proxy.url()))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.json().await.unwrap();
    (status, body)
}

fn account_named<'a>(status: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    status["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == name)
        .unwrap()
}

/// Poll `/status` until account `name`'s cooldown deadline is in the future,
/// then return `until - now_ms` (the remaining cooldown window). A 429 is now a
/// per-model-bucket signal, so the deadline lives in `model_cooldowns` (the
/// soonest bucket) rather than the account-wide `cooldown_until_ms`; account-wide
/// events (401/403/529) still land on the latter. Take the max of both so the
/// duration invariants hold regardless of which path set the bench.
async fn cooldown_remaining_ms(client: &Client, proxy: &TestServer, name: &str) -> u64 {
    for _ in 0..50 {
        let status = status_json(client, proxy).await;
        let acct = account_named(&status, name);
        let account_wide = acct["cooldown_until_ms"].as_u64().unwrap_or(0);
        let soonest_model = acct["model_cooldowns"]
            .as_object()
            .map(|m| m.values().filter_map(|v| v.as_u64()).max().unwrap_or(0))
            .unwrap_or(0);
        let until = account_wide.max(soonest_model);
        if until > now_ms() {
            return until - now_ms();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    0
}

/// A model-scoped 429 leaves the account account-wide "available" but with a
/// cooling entry in `model_cooldowns`. Assert that shape (replaces the old
/// account-wide `status == "cooling"` check).
fn assert_model_cooling(status: &serde_json::Value, name: &str) {
    let acct = account_named(status, name);
    assert!(
        acct["model_cooldowns"]
            .as_object()
            .map(|m| !m.is_empty())
            .unwrap_or(false),
        "{name} should have a cooling model bucket after its 429: {:?}",
        acct["model_cooldowns"]
    );
}

// ===========================================================================
// A. Cooldown DECISIONS — the 429/529/403 status ladder (poison A, heal via B)
// ===========================================================================

/// A burst (non-exhausted) 429 from A carries NO exhaustion headers, so it is
/// benched only briefly (seconds) — never parked for minutes. The request
/// fails over to B and succeeds; A is left cooling on a SHORT bench.
#[tokio::test]
async fn char_burst_429_cools_short_and_fails_over() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("retry-after", "3")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"slow"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "fails over to B after A's burst 429");
    let _ = resp.bytes().await;

    assert_eq!(caps.len(), 2);
    assert_eq!(caps.auth(0), format!("Bearer {TOKEN_A}"));
    assert_eq!(caps.auth(1), format!("Bearer {TOKEN_B}"));
    // Both attempts carried the request through to the messages endpoint intact.
    assert_eq!(caps.get(0).uri, "/v1/messages");
    assert!(
        !caps.get(1).body.is_empty(),
        "the failover retry forwards a body"
    );

    // Burst bench: base clamps retry-after 3s into [2s,15s], + up to 3s jitter.
    // The invariant the refactor must preserve is "short, seconds not minutes".
    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (1_000..=20_000).contains(&remaining),
        "burst 429 cools acct-1 briefly (got {remaining}ms), not for minutes"
    );
    let status = status_json(&client, &proxy).await;
    assert_model_cooling(&status, "acct-1");
}

/// An EXHAUSTED 429 (unified 5h window at `exhausted`, reset far in the future)
/// is real quota drain, not a burst — A is cooled until (near) the window reset,
/// far longer than the burst bench. The request still fails over to B.
#[tokio::test]
async fn char_exhausted_429_cools_until_window_reset() {
    let reset_5h = now_secs() + 900; // 15 minutes out
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"quota"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;

    // Exhausted cooldown ≈ (reset - now) + 500ms, with a five-minute floor
    // and an eight-day safety ceiling.
    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        remaining >= 5 * 60_000,
        "exhausted 429 cools at least 5min (got {remaining}ms)"
    );
    assert!(
        remaining <= 16 * 60_000,
        "a 15-minute provider reset must stay near its horizon (got {remaining}ms)"
    );
    // Clearly distinct from the ~seconds burst bench.
    assert!(
        remaining > 60_000,
        "exhausted cooldown far exceeds burst bench"
    );
}

/// Anthropic's real ordinary exhaustion spelling is `rejected`, not
/// `exhausted`. Full utilization plus a future reset must take the same durable
/// path, preserve a multi-day provider horizon, disappear from routing, and
/// render as exhausted rather than free.
#[tokio::test]
async fn char_production_rejected_window_routes_and_reports_exhausted() {
    let reset_7d = now_secs() + 35 * 60 * 60;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-status", "rejected")
                .header("anthropic-ratelimit-unified-5h-status", "allowed")
                .header("anthropic-ratelimit-unified-5h-utilization", "0.42")
                .header(
                    "anthropic-ratelimit-unified-5h-reset",
                    (now_secs() + 60 * 60).to_string(),
                )
                .header("anthropic-ratelimit-unified-7d-status", "rejected")
                .header("anthropic-ratelimit-unified-7d-utilization", "1.0")
                .header("anthropic-ratelimit-unified-7d-reset", reset_7d.to_string())
                .header("anthropic-ratelimit-unified-overage-status", "rejected")
                .header(
                    "anthropic-ratelimit-unified-overage-disabled-reason",
                    "org_level_disabled",
                )
                .header(
                    "anthropic-ratelimit-unified-representative-claim",
                    "seven_day",
                )
                .header("retry-after", (35 * 60 * 60).to_string())
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"quota"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let first = post_messages(&client, &proxy).await;
    assert_eq!(first.status(), 200, "the healthy account serves failover");
    let _ = first.bytes().await;
    let second = post_messages(&client, &proxy).await;
    assert_eq!(second.status(), 200);
    let _ = second.bytes().await;
    assert_eq!(
        (0..caps.len())
            .filter(|&index| caps.auth(index) == format!("Bearer {TOKEN_A}"))
            .count(),
        1,
        "the production-rejected account must not be retried after its terminal"
    );

    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (35 * 60 * 60_000 - 2_000..=35 * 60 * 60_000 + 31_000).contains(&remaining),
        "the 35-hour provider horizon plus bounded failover stagger must survive: {remaining}ms"
    );
    let status = status_json(&client, &proxy).await;
    let account = account_named(&status, "acct-1");
    assert_eq!(account["status"], "exhausted");
    assert_eq!(account["available"], false);
    assert_eq!(account["quota_exhausted"], true);
    assert_eq!(status["apparent_free"], 1);
    assert_eq!(status["effective_free"], 1);
}

/// Reconstructed DEF-684 header shape: ordinary windows are allowed while
/// extra usage is explicitly refused. One family bench must outlast both the
/// included reset and Retry-After, and a pin cannot force immediate reselection.
#[tokio::test]
async fn char_overage_credit_rejection_benches_family_once_without_blocking_siblings() {
    for reason in ["out_of_credits", "org_level_disabled"] {
        let caps = Captures::default();
        let reset = now_secs() + 3_600;
        let responder: Responder = Arc::new(move |auth, _| {
            if auth == format!("Bearer {TOKEN_A}") {
                Response::builder()
                    .status(429)
                    .header("anthropic-ratelimit-unified-5h-status", "allowed")
                    .header("anthropic-ratelimit-unified-5h-utilization", "0.1")
                    .header("anthropic-ratelimit-unified-7d-status", "allowed")
                    .header("anthropic-ratelimit-unified-7d-utilization", "0.2")
                    .header("anthropic-ratelimit-unified-overage-status", "rejected")
                    .header(
                        "anthropic-ratelimit-unified-overage-disabled-reason",
                        reason,
                    )
                    .header("anthropic-ratelimit-unified-7d_oi-reset", reset.to_string())
                    .header("retry-after", "7200")
                    .body(Body::from(
                        r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                    ))
                    .unwrap()
            } else {
                ok_json()
            }
        });
        let upstream = TestServer::start(programmable_upstream(
            caps.clone(),
            "/v1/messages",
            responder,
        ))
        .await;
        let cfg = base_cfg(
            upstream.url(),
            vec![
                oauth_account("acct-1", TOKEN_A),
                oauth_account("acct-2", TOKEN_B),
            ],
        );
        let state = StateStore::new_empty();
        state.set_override(None, "alerts", "muted").unwrap();
        state.set_pinned(Some("acct-1".into()));
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let client = isolated_install_identity::managed_client();
        for _ in 0..2 {
            let response = post_messages(&client, &proxy).await;
            assert_eq!(response.status(), 200);
            response.bytes().await.unwrap();
        }
        assert_eq!(
            (0..caps.len())
                .filter(|&i| caps.auth(i) == format!("Bearer {TOKEN_A}"))
                .count(),
            1
        );
        let account = state.account_states()["acct-1"].clone();
        assert_eq!(account.cooldown_until_ms, 0, "no account-wide bench");
        let remaining = account.model_cooldown_until_ms["fable"].saturating_sub(now_ms());
        assert!(
            (7_195_000..=7_231_000).contains(&remaining),
            "{reason}: {remaining}"
        );
        assert!(state.is_available_for_model("acct-1", "sonnet"));
        assert!(!account.hard_blocked());
        let status = status_json(&client, &proxy).await;
        assert_eq!(account_named(&status, "acct-1")["model_benched"], true);
        assert_eq!(account_named(&status, "acct-1")["quota_exhausted"], false);
    }
}

/// Reconstructed 2026-10-21 17:41 shape (state-engine observations: 5h
/// `rejected` at 1.0 with a 79-minute reset, 7d `allowed` at 0.35; cooling log:
/// overage rejected, no Fable-share envelope; the `7d_oi` triple as stored on
/// an ordinary bw3lfg response). The weekly `7d_oi` reset is present but its
/// window is not exhausted, so the Fable bench must end at the 5h reset, not
/// six days later, and the request must fail over to acct-2.
#[tokio::test]
async fn char_overage_rejection_on_exhausted_five_hour_window_benches_fable_until_five_hour_reset()
{
    for reason in ["out_of_credits", "org_level_disabled"] {
        let caps = Captures::default();
        let reset_5h = now_secs() + 4_740;
        let reset_weekly = now_secs() + 537_524;
        let responder: Responder = Arc::new(move |auth, _| {
            if auth == format!("Bearer {TOKEN_A}") {
                Response::builder()
                    .status(429)
                    .header("anthropic-ratelimit-unified-status", "rejected")
                    .header(
                        "anthropic-ratelimit-unified-representative-claim",
                        "five_hour",
                    )
                    .header("anthropic-ratelimit-unified-5h-status", "rejected")
                    .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                    .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                    .header("anthropic-ratelimit-unified-7d-status", "allowed")
                    .header("anthropic-ratelimit-unified-7d-utilization", "0.35")
                    .header(
                        "anthropic-ratelimit-unified-7d-reset",
                        reset_weekly.to_string(),
                    )
                    .header("anthropic-ratelimit-unified-overage-status", "rejected")
                    .header(
                        "anthropic-ratelimit-unified-overage-disabled-reason",
                        reason,
                    )
                    .header("anthropic-ratelimit-unified-7d_oi-status", "allowed")
                    .header("anthropic-ratelimit-unified-7d_oi-utilization", "0.66")
                    .header(
                        "anthropic-ratelimit-unified-7d_oi-reset",
                        reset_weekly.to_string(),
                    )
                    .body(Body::from(
                        r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                    ))
                    .unwrap()
            } else {
                ok_json()
            }
        });
        let upstream = TestServer::start(programmable_upstream(
            caps.clone(),
            "/v1/messages",
            responder,
        ))
        .await;
        let cfg = base_cfg(
            upstream.url(),
            vec![
                oauth_account("acct-1", TOKEN_A),
                oauth_account("acct-2", TOKEN_B),
            ],
        );
        let state = StateStore::new_empty();
        state.set_override(None, "alerts", "muted").unwrap();
        state.set_pinned(Some("acct-1".into()));
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let client = isolated_install_identity::managed_client();
        for _ in 0..2 {
            let response = post_messages(&client, &proxy).await;
            assert_eq!(response.status(), 200, "{reason}: Fable fails over");
            response.bytes().await.unwrap();
        }
        assert_eq!(
            (0..caps.len())
                .filter(|&i| caps.auth(i) == format!("Bearer {TOKEN_A}"))
                .count(),
            1,
            "{reason}: the benched account is not reselected"
        );
        let account = state.account_states()["acct-1"].clone();
        let deadline = account.model_cooldown_until_ms["fable"];
        let reset_5h_ms = reset_5h * 1_000;
        assert!(
            (reset_5h_ms..=reset_5h_ms + 31_000).contains(&deadline),
            "{reason}: the Fable bench must end at the 5h reset: {deadline} vs {reset_5h_ms}"
        );
    }
}

/// Production Fable-share exhaustion does not label the ordinary 5h/7d window
/// `exhausted`: it rejects the dedicated seven-day overage-included (`7d_oi`)
/// claim instead. The real envelope below must therefore bench only A's Fable
/// bucket until the provider reset, rather than treating the multi-day
/// Retry-After as a burst and truncating it to 15s. The request still fails over
/// to B, and every non-Fable family on A remains eligible.
#[tokio::test]
async fn char_fable_share_exhaustion_honors_provider_reset_for_fable_only() {
    let reset_7d_oi = now_secs() + 2 * 60 * 60;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            // The A15 share-rejection envelope: header NAMES from the corpus
            // fixture; resets re-anchored to this test's clock.
            let mut builder = Response::builder().status(429);
            for (name, value) in provider_fixtures::corpus_header_pairs(
                include_str!("fixtures/provider/anthropic/fable-share-rejection.json"),
                &[(
                    "anthropic-ratelimit-unified-7d_oi-reset",
                    reset_7d_oi.to_string(),
                )],
            ) {
                builder = builder.header(name, value);
            }
            return builder
                // Characterization extras the corpus envelope does not carry:
                // per-window resets, plus the WINDOWLESS unified reset that only
                // the substring `raw_reset_hint` reads (flagged unverified in
                // tests/fixtures/provider/README.md row 8, pending operator
                // capture).
                .header(
                    "anthropic-ratelimit-unified-5h-reset",
                    (now_secs() + 60 * 60).to_string(),
                )
                .header(
                    "anthropic-ratelimit-unified-7d-reset",
                    reset_7d_oi.to_string(),
                )
                .header(
                    "anthropic-ratelimit-unified-reset",
                    reset_7d_oi.to_string(),
                )
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"rate limit exceeded"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "Fable request fails over to B");
    let _ = resp.bytes().await;
    assert_eq!(caps.len(), 2);
    assert_eq!(caps.auth(0), format!("Bearer {TOKEN_A}"));
    assert_eq!(caps.auth(1), format!("Bearer {TOKEN_B}"));

    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (90 * 60_000..=2 * 60 * 60_000 + 5_000).contains(&remaining),
        "Fable share exhaustion must honor the provider's ~2h reset, got {remaining}ms"
    );
    let status = status_json(&client, &proxy).await;
    let acct = account_named(&status, "acct-1");
    let model_cooldowns = acct["model_cooldowns"].as_object().unwrap();
    assert_eq!(
        model_cooldowns
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["fable"],
        "share exhaustion must bench only the Fable family"
    );
    assert_eq!(
        acct["cooldown_until_ms"].as_u64().unwrap_or(0),
        0,
        "share exhaustion must not bench the whole account"
    );
}

/// A 529 overloaded response cools the account ~30s, then fails over.
#[tokio::test]
async fn char_529_overloaded_cools_thirty_seconds() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(529)
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"overloaded_error"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "529 fails over to B");
    let _ = resp.bytes().await;

    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (20_000..=32_000).contains(&remaining),
        "529 cools ~30s (got {remaining}ms)"
    );
}

/// Negative control: a generic 403 with no provider machine code is not enough
/// evidence to infer billing or organization policy. It retains the bounded
/// legacy 30-minute cooldown and fails over.
#[tokio::test]
async fn char_403_forbidden_cools_thirty_minutes() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(403)
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"forbidden"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "403 fails over to B");
    let _ = resp.bytes().await;

    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (29 * 60_000..=31 * 60_000).contains(&remaining),
        "403 on an Anthropic account cools ~30min (got {remaining}ms)"
    );
}

/// Anthropic's exact nested organization-policy code is a durable entitlement
/// block, not a cooldown, auth failure, user disable, or quota exhaustion.
#[tokio::test]
async fn char_403_organization_code_blocks_without_false_exhaustion() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(403)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"permission_error","details":{"error_code":"oauth_not_allowed_for_organization"}}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let first = post_messages(&client, &proxy).await;
    assert_eq!(first.status(), 200, "healthy account serves failover");
    let _ = first.bytes().await;
    let second = post_messages(&client, &proxy).await;
    assert_eq!(second.status(), 200, "blocked account stays out of routing");
    let _ = second.bytes().await;

    assert_eq!(
        (0..caps.len())
            .filter(|&index| caps.auth(index) == format!("Bearer {TOKEN_A}"))
            .count(),
        1,
        "the blocked account must not be retried"
    );
    let status = status_json(&client, &proxy).await;
    let blocked = account_named(&status, "acct-1");
    assert_eq!(blocked["status"], "organization_blocked");
    assert_eq!(blocked["billing_status"], "unknown");
    assert_eq!(blocked["inference_access"], "organization_blocked");
    assert_eq!(blocked["access_blocked"], true);
    assert_eq!(
        blocked["provider_error_code"],
        "oauth_not_allowed_for_organization"
    );
    assert_eq!(blocked["quota_exhausted"], false);
    assert_eq!(blocked["auth_failed"], false);
    assert_eq!(blocked["disabled"], false);
    assert_eq!(blocked["cooldown_until_ms"], 0);
}

/// When every compatible account carries authoritative entitlement evidence,
/// the client receives a truthful permission error with no quota retry hint.
#[tokio::test]
async fn char_all_organization_blocked_returns_permission_403() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| {
        Response::builder()
            .status(403)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"type":"error","error":{"type":"permission_error","details":{"error_code":"oauth_not_allowed_for_organization"}}}"#,
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(caps, "/v1/messages", responder)).await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let response = post_messages(&isolated_install_identity::managed_client(), &proxy).await;

    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(response.headers().get("retry-after").is_none());
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["error"]["type"], "permission_error");
    assert_eq!(body["error"]["code"], "pool_access_blocked");
    assert_ne!(body["error"]["type"], "rate_limit_error");
}

/// Status and readiness keep billing authority out of the quota/exhaustion
/// counters even when it makes the subscription unusable.
#[tokio::test]
async fn char_past_due_status_and_readiness_are_not_exhaustion() {
    let upstream = TestServer::start(programmable_upstream(
        Captures::default(),
        "/v1/messages",
        Arc::new(|_auth: String, _idx| ok_json()),
    ))
    .await;
    let state = StateStore::new_empty();
    state.set_billing_status("acct-1", throttle::state::BillingStatus::PastDue);
    let cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    let (app, _, _) = create_app_with_state(cfg, state, None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let status = status_json(&client, &proxy).await;
    let account = account_named(&status, "acct-1");
    assert_eq!(account["status"], "billing_past_due");
    assert_eq!(account["billing_status"], "past_due");
    assert_eq!(account["access_blocked"], true);
    assert_eq!(account["quota_exhausted"], false);

    let (ready_status, ready) = ready_json(&client, &proxy).await;
    assert_eq!(ready_status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready["billing_blocked_subscriptions"], 1);
    assert_eq!(ready["organization_blocked_subscriptions"], 0);
    assert_eq!(ready["exhausted_subscriptions"], 0);
    assert_eq!(ready["usable_subscriptions"], 0);
}

// ===========================================================================
// B. Cooldown DECISIONS on a SUCCESSFUL 200 — proactive buy-more avoidance
// ===========================================================================

/// A 200 whose 7d window is at/over ~90% util (`allowed_warning`, reset in the
/// future) still returns to the client, but the account is briefly cooled
/// (NEAR_CAP_COOL_MS = 2min) so routing prefers fresher lanes.
#[tokio::test]
async fn char_near_cap_7d_guard_cools_two_minutes_on_success() {
    let reset_7d = now_secs() + 3 * 24 * 3600;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |_auth: String, _idx| {
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("anthropic-ratelimit-unified-7d-utilization", "0.95")
            .header("anthropic-ratelimit-unified-7d-reset", reset_7d.to_string())
            .header("anthropic-ratelimit-unified-7d-status", "allowed_warning")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "id": "msg_nearcap",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 1, "output_tokens": 1}
                }))
                .unwrap(),
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    // Single account: the 200 is served AND the account cools afterward.
    let cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "near-cap request still succeeds");
    let _ = resp.bytes().await;

    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (60_000..=2 * 60_000).contains(&remaining),
        "near-cap 7d guard cools ~2min (got {remaining}ms)"
    );
}

/// A 200 with the included window `exhausted` AND overage `disabled` is the
/// "buy more tokens" trap: still served, but the account is cooled until the
/// binding window's reset (clamped [1min, 10min]) so later turns skip it.
#[tokio::test]
async fn char_overage_disabled_exhaustion_cools_on_success() {
    let reset_5h = now_secs() + 300; // 5 minutes out
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |_auth: String, _idx| {
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
            .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
            .header("anthropic-ratelimit-unified-5h-status", "exhausted")
            .header("anthropic-ratelimit-unified-overage-status", "disabled")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "id": "msg_overage",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 1, "output_tokens": 1}
                }))
                .unwrap(),
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(
        resp.status(),
        200,
        "overage-exhausted request still succeeds"
    );
    let _ = resp.bytes().await;

    let remaining = cooldown_remaining_ms(&client, &proxy, "acct-1").await;
    assert!(
        (60_000..=10 * 60_000).contains(&remaining),
        "overage-disabled exhaustion cools within [1min,10min] (got {remaining}ms)"
    );
}

// ===========================================================================
// C. 400 long-context self-heal ladder (strip 1M beta + retry SAME account)
// ===========================================================================

/// A 400 that names the long-context beta rejection self-heals: throttle strips
/// the 1M beta header and retries the SAME account once. The client sees the
/// eventual 200; the retry no longer advertises the 1M beta.
#[tokio::test]
async fn char_400_long_context_self_heals_by_stripping_beta() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, idx: usize| {
        if idx == 0 {
            return Response::builder()
                .status(400)
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"The long context beta is not yet available for this subscription"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-beta", "context-1m-2025-08-07")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "long-context 400 self-heals to a 200");
    let _ = resp.bytes().await;

    assert_eq!(
        caps.len(),
        2,
        "same account is retried once after stripping beta"
    );
    // First attempt carried the 1M beta; the healed retry must not.
    let beta0 = caps
        .get(0)
        .headers
        .get("anthropic-beta")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        beta0.contains("context-1m-2025-08-07"),
        "first attempt sent the 1M beta"
    );
    let beta1 = caps
        .get(1)
        .headers
        .get("anthropic-beta")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        !beta1.contains("context-1m-2025-08-07"),
        "healed retry drops the 1M beta (got {beta1:?})"
    );
    assert_eq!(caps.auth(0), format!("Bearer {TOKEN_A}"));
    assert_eq!(
        caps.auth(1),
        format!("Bearer {TOKEN_A}"),
        "retry stays on the same account"
    );
}

/// The legacy loop drops the paid hold when it continues after a long-context
/// 400. The guard therefore books the full first-attempt reservation before
/// the second attempt takes its own hold.
#[tokio::test]
async fn char_400_long_context_heal_books_the_first_attempts_hold_in_full() {
    let caps = Captures::default();
    let state = StateStore::new_empty();
    let observed = Arc::new(Mutex::new(None::<(f64, f64)>));
    let observed_state = state.clone();
    let observed_values = Arc::clone(&observed);
    let responder: Responder = Arc::new(move |_auth: String, idx: usize| {
        if idx == 0 {
            return Response::builder()
                .status(400)
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"The long context beta is not yet available for this subscription"}}"#,
                ))
                .unwrap();
        }
        if idx == 1 {
            let spend = observed_state.account_spend_today_usd("api-overflow");
            let reserved = observed_state.reserved_today_usd("api-overflow");
            *observed_values.lock().unwrap() = Some((spend, reserved));
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![apikey_account(
            "api-overflow",
            "sk-overflow",
            Some(upstream.url()),
        )],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-beta", "context-1m-2025-08-07")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.bytes().await;

    assert_eq!(caps.len(), 2, "the paid lane retries the same request");
    assert_eq!(caps.auth(0), "Bearer sk-overflow");
    assert_eq!(caps.auth(1), "Bearer sk-overflow");
    let (spend_after_first, reserved_for_second) = observed
        .lock()
        .unwrap()
        .expect("the second paid dispatch observes the first settlement");
    assert!(spend_after_first > 0.0);
    assert!(reserved_for_second > 0.0);
    assert_eq!(
        spend_after_first, reserved_for_second,
        "the first 400 books the full hold before the second hold"
    );
    let rows = state.recent_requests_snapshot();
    assert!(rows
        .iter()
        .any(|row| row.account == "api-overflow" && row.paid));
    assert_eq!(state.reserved_today_usd("api-overflow"), 0.0);
}

/// A 400 that is NOT the long-context rejection is returned unchanged, no retry.
#[tokio::test]
async fn char_400_non_long_context_is_returned_unchanged() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| {
        Response::builder()
            .status(400)
            .body(Body::from(
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"bad max_tokens"}}"#,
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-beta", "context-1m-2025-08-07")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        400,
        "an unrelated 400 is passed through as-is"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["message"], "bad max_tokens");
    assert_eq!(caps.len(), 1, "no retry for a non-long-context 400");
}

// ===========================================================================
// D. API-key 401 — no refresh possible, cool 5min (clean, no OAuth network)
// ===========================================================================

/// A 401 on an API-key account cannot be refreshed, so it is cooled 5min. With
/// no other account the request ends in an honest 429.
#[tokio::test]
async fn char_apikey_401_cools_five_minutes_no_refresh() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| {
        Response::builder()
            .status(401)
            .body(Body::from(
                r#"{"type":"error","error":{"type":"authentication_error"}}"#,
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![apikey_account("api-1", "sk-serveloop", None)],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    // No servable account left → honest 429.
    assert_eq!(resp.status(), 429);
    let _ = resp.bytes().await;

    let remaining = cooldown_remaining_ms(&client, &proxy, "api-1").await;
    assert!(
        (4 * 60_000..=5 * 60_000 + 5_000).contains(&remaining),
        "API-key 401 cools ~5min (got {remaining}ms)"
    );
    assert_eq!(
        caps.len(),
        1,
        "API-key 401 is not retried on the same account"
    );
}

// ===========================================================================
// E. Account selection + exclusion-set failover growth
// ===========================================================================

/// The first two attempts 429 (poisoned by call index, so routing order is
/// irrelevant) and the third succeeds: the exclusion (`tried`) set grows once
/// per failover, so three DISTINCT accounts are selected — one per attempt —
/// and the two that 429'd are left cooling while the winner stays available.
#[tokio::test]
async fn char_exclusion_set_grows_across_two_failovers() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |_auth: String, idx: usize| {
        if idx < 2 {
            return Response::builder()
                .status(429)
                .header("retry-after", "2")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
            oauth_account("acct-3", "serveloop-token-C"),
        ],
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "the third, untried account succeeds");
    let _ = resp.bytes().await;

    // Exactly three attempts, each on a distinct account (the exclusion set
    // grew by one after each 429 so no account is re-selected mid-request).
    assert_eq!(
        caps.len(),
        3,
        "one attempt per account — exclusion set grew twice"
    );
    let mut auths: Vec<String> = (0..3).map(|i| caps.auth(i)).collect();
    auths.sort();
    auths.dedup();
    assert_eq!(auths.len(), 3, "three distinct accounts were selected");

    // The two accounts that 429'd have a cooling model bucket; exactly one
    // served and is healthy. (429s are per-model-scoped now, so the bench lands
    // in `model_cooldowns`, not the account-wide status.)
    let status = status_json(&client, &proxy).await;
    let cooling = ["acct-1", "acct-2", "acct-3"]
        .iter()
        .filter(|n| {
            account_named(&status, n)["model_cooldowns"]
                .as_object()
                .map(|m| !m.is_empty())
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        cooling, 2,
        "the two failed accounts have a cooling model bucket"
    );
    let winner = status["last_used_account"].as_str().unwrap();
    assert_eq!(account_named(&status, winner)["status"], "available");
}

// ===========================================================================
// F. Overflow spill + budget reservation + over-budget rejection
// ===========================================================================

fn overflow_cfg(
    server_upstream: String,
    accounts: Vec<AccountConfig>,
    overflow: ApiOverflowConfig,
) -> Config {
    let mut cfg = base_cfg(server_upstream, accounts);
    cfg.api_overflow = overflow;
    cfg
}

/// When the only subscription account exhausts (429), the request spills to the
/// budget-capped API overflow lane and succeeds there. The served request is
/// recorded as paid (the reservation was reserved pre-dispatch and reconciled).
#[tokio::test]
async fn char_overflow_spill_when_subscription_exhausts() {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    // Sub account A 429-exhausts; the overflow API key serves 200.
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 0, // isolate the SPILL path from warm-start
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 200, "spills to overflow and succeeds");
    let _ = resp.bytes().await;

    assert_eq!(caps.len(), 2, "sub tried first, then overflow");
    assert_eq!(caps.auth(0), format!("Bearer {TOKEN_A}"));
    // The paid lane replaces the subscription credential with its API-key Bearer.
    assert_eq!(
        caps.auth(1),
        "Bearer sk-overflow",
        "spilled to the API-key overflow lane"
    );
    assert_eq!(caps.header(1, "x-api-key"), "", "no second credential");

    // The served request is recorded on the paid lane.
    let mut log = serde_json::Value::Null;
    for _ in 0..50 {
        let status = status_json(&client, &proxy).await;
        if status["recent_requests"]
            .as_array()
            .is_some_and(|r| r.iter().any(|e| e["status"] == 200))
        {
            log = status["recent_requests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["status"] == 200)
                .unwrap()
                .clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert_eq!(log["account"], "api-overflow");
    assert_eq!(log["paid"], true, "overflow-served request is marked paid");
}

/// DEF-680: a newly released, explicitly supported model must reach the paid
/// overflow lane after a subscription-scoped exhaustion. The exact wire model
/// is load-bearing: before Fable 5.1 entered the strict price registry the
/// first 429 was followed by a local "unpriced model" refusal, so no paid
/// upstream request existed even though the account monitor remained green.
#[tokio::test]
async fn char_fable_5_1_exhaustion_spills_to_the_metered_lane() {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        fable_5_1_ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "claude-fable-5-1",
            "max_tokens": 8,
            "system": [{
                "type": "text",
                "text": "cache me",
                "cache_control": {"type": "ephemeral", "ttl": "5m"},
            }],
            "messages": [{"role": "user", "content": "hi"}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "Fable 5.1 spills and succeeds");
    let _ = resp.bytes().await;

    assert_eq!(
        caps.len(),
        2,
        "subscription tried first, then paid overflow"
    );
    assert_eq!(caps.auth(0), format!("Bearer {TOKEN_A}"));
    assert_eq!(caps.auth(1), "Bearer sk-overflow");
    assert_eq!(caps.header(1, "x-api-key"), "", "no second credential");
    let paid_body: serde_json::Value = serde_json::from_slice(&caps.get(1).body).unwrap();
    assert_eq!(paid_body["model"], "claude-fable-5-1");
    assert_eq!(paid_body["system"][0]["cache_control"]["ttl"], "5m");
    let expected = throttle::pricing::strict_api_cost_usd(
        "claude-fable-5-1",
        throttle::pricing::TokenSpend {
            input: 2,
            cache_read: 1_000,
            cache_creation: 1_000,
            cache_creation_1h: 0,
            output: 1,
        },
    )
    .unwrap();
    let settled = state.account_spend_today_usd("api-overflow");
    assert!(
        (settled - expected).abs() < 1e-12,
        "paid terminal must settle through the Fable 5.1 four-class row: {settled} vs {expected}"
    );
    assert_eq!(state.reserved_today_usd("api-overflow"), 0.0);
}

/// The subscription exhausts with a production-shaped 429 and the request
/// carries one explicit cache TTL; the paid overflow account answers with the
/// given Anthropic `usage` object. Returns the client status, the captures and
/// the state so a test can read what dispatched and what settled.
async fn spill_with_cache_ttl(
    model: &'static str,
    ttl: &'static str,
    usage: serde_json::Value,
) -> (u16, Captures, StateStore) {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "id": "msg_cache_ttl_ok",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": usage.clone(),
                }))
                .unwrap(),
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": model,
            "max_tokens": 8,
            "system": [{
                "type": "text",
                "text": "cache me",
                "cache_control": {"type": "ephemeral", "ttl": ttl},
            }],
            "messages": [{"role": "user", "content": "hi"}],
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let _ = resp.bytes().await;
    (status, caps, state)
}

/// BEY-7208: a `ttl: "1h"` cache write on the paid lane is no longer a
/// Fable-only refusal or a silent five-minute settlement. On every priced
/// Anthropic model (Opus 5.5 here, which the pre-repair guard admitted and
/// settled at 1.25x) the request is held at the one-hour rate, dispatched with
/// its TTL intact, and settled from the provider's split at 2x input.
#[tokio::test]
async fn char_one_hour_cache_write_settles_at_the_one_hour_rate() {
    let usage = json!({
        "input_tokens": 2,
        "cache_read_input_tokens": 1_000,
        "cache_creation_input_tokens": 1_000,
        "cache_creation": {
            "ephemeral_5m_input_tokens": 0,
            "ephemeral_1h_input_tokens": 1_000,
        },
        "output_tokens": 1,
    });
    let (status, caps, state) = spill_with_cache_ttl("claude-opus-5-5", "1h", usage).await;
    assert_eq!(status, 200, "a priced one-hour write spills and succeeds");
    assert_eq!(caps.len(), 2, "subscription first, then paid overflow");
    assert_eq!(caps.auth(1), "Bearer sk-overflow");
    let paid_body: serde_json::Value = serde_json::from_slice(&caps.get(1).body).unwrap();
    assert_eq!(paid_body["system"][0]["cache_control"]["ttl"], "1h");

    let one_hour = throttle::pricing::strict_api_cost_usd(
        "claude-opus-5-5",
        throttle::pricing::TokenSpend {
            input: 2,
            cache_read: 1_000,
            cache_creation: 0,
            cache_creation_1h: 1_000,
            output: 1,
        },
    )
    .unwrap();
    let five_minute = throttle::pricing::strict_api_cost_usd(
        "claude-opus-5-5",
        throttle::pricing::TokenSpend {
            input: 2,
            cache_read: 1_000,
            cache_creation: 1_000,
            cache_creation_1h: 0,
            output: 1,
        },
    )
    .unwrap();
    let settled = state.account_spend_today_usd("api-overflow");
    assert!(
        (settled - one_hour).abs() < 1e-12,
        "one-hour writes settle at 2x input: {settled} vs {one_hour}"
    );
    assert!(
        (settled - five_minute).abs() > 1e-6,
        "a settlement at the five-minute 1.25x ({five_minute}) is the under-settlement this repairs"
    );
    assert_eq!(state.reserved_today_usd("api-overflow"), 0.0);
}

/// BEY-7208: when the provider omits the TTL split, a `1h` request settles
/// every cache write at the one-hour rate, never the cheaper default.
#[tokio::test]
async fn char_one_hour_cache_write_without_a_split_settles_at_the_one_hour_rate() {
    let usage = json!({
        "input_tokens": 2,
        "cache_read_input_tokens": 1_000,
        "cache_creation_input_tokens": 1_000,
        "output_tokens": 1,
    });
    let (status, caps, state) = spill_with_cache_ttl("claude-opus-5-5", "1h", usage).await;
    assert_eq!(status, 200);
    assert_eq!(caps.len(), 2);
    let expected = throttle::pricing::strict_api_cost_usd(
        "claude-opus-5-5",
        throttle::pricing::TokenSpend {
            input: 2,
            cache_read: 1_000,
            cache_creation: 0,
            cache_creation_1h: 1_000,
            output: 1,
        },
    )
    .unwrap();
    let settled = state.account_spend_today_usd("api-overflow");
    assert!(
        (settled - expected).abs() < 1e-12,
        "a missing split on a one-hour request settles at the one-hour rate: {settled} vs {expected}"
    );
}

/// BEY-7208: Fable 5.1's $20/MTok one-hour write now has its own price
/// column, so the paid lane admits it (the pre-repair guard refused it) and
/// settles a mixed split exactly: five-minute writes at $12.50, one-hour
/// writes at $20.
#[tokio::test]
async fn char_fable_5_1_one_hour_cache_write_is_admitted_and_settles_its_split() {
    let usage = json!({
        "input_tokens": 2,
        "cache_read_input_tokens": 1_000,
        "cache_creation_input_tokens": 1_000,
        "cache_creation": {
            "ephemeral_5m_input_tokens": 400,
            "ephemeral_1h_input_tokens": 600,
        },
        "output_tokens": 1,
    });
    let (status, caps, state) = spill_with_cache_ttl("claude-fable-5-1", "1h", usage).await;
    assert_eq!(status, 200, "Fable 5.1 one-hour writes reach the paid lane");
    assert_eq!(caps.len(), 2);
    assert_eq!(caps.auth(1), "Bearer sk-overflow");
    let expected = throttle::pricing::strict_api_cost_usd(
        "claude-fable-5-1",
        throttle::pricing::TokenSpend {
            input: 2,
            cache_read: 1_000,
            cache_creation: 400,
            cache_creation_1h: 600,
            output: 1,
        },
    )
    .unwrap();
    let settled = state.account_spend_today_usd("api-overflow");
    assert!(
        (settled - expected).abs() < 1e-12,
        "mixed split settles each class at its own rate: {settled} vs {expected}"
    );
}

/// A cache TTL with no price class (here `24h`, on a non-Fable model) must be
/// refused before both the paid budget reservation and the provider dispatch.
#[tokio::test]
async fn char_unpriced_cache_ttl_never_reaches_the_metered_lane() {
    let usage = json!({"input_tokens": 1, "output_tokens": 1});
    let (status, caps, state) = spill_with_cache_ttl("claude-opus-5-5", "24h", usage).await;
    assert_eq!(status, 429, "unpriceable paid fallback fails closed");
    assert_eq!(caps.len(), 1, "only the subscription attempt may dispatch");
    assert_eq!(caps.auth(0), format!("Bearer {TOKEN_A}"));
    assert_eq!(caps.header(0, "x-api-key"), "");
    assert_eq!(
        state.reserved_today_usd("api-overflow"),
        0.0,
        "rejection must precede the paid budget hold"
    );
    assert_eq!(state.account_spend_today_usd("api-overflow"), 0.0);
}

fn count_tokens_json() -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"input_tokens":12}"#))
        .unwrap()
}

/// BEY-7209: a token count on an exhausted pool is refused honestly. It never
/// reaches the paid lane, whose `count_tokens` answer carries no usage and
/// would therefore settle the whole conservative hold as spend.
#[tokio::test]
async fn char_count_tokens_on_an_exhausted_pool_never_reaches_the_metered_lane() {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        count_tokens_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages/count_tokens",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 5,
        warmup_ms: 60_000,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages/count_tokens", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", "host/wt/count-exhausted/agent")
        .json(&json!({
            "model": "claude-opus-5-5",
            "messages": [{"role": "user", "content": "count me"}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        429,
        "an exhausted pool refuses the count honestly"
    );
    let _ = resp.bytes().await;
    assert!(caps.len() >= 1, "the subscription was tried");
    for i in 0..caps.len() {
        assert_eq!(
            caps.auth(i),
            format!("Bearer {TOKEN_A}"),
            "attempt {i} must stay on the subscription, never the metered lane"
        );
    }
    assert_eq!(
        state.reserved_today_usd("api-overflow"),
        0.0,
        "no paid hold"
    );
    assert_eq!(
        state.account_spend_today_usd("api-overflow"),
        0.0,
        "zero paid settlement for a count"
    );
}

/// BEY-7209: a token count neither warm-starts onto the paid lane nor spends
/// the trace's warm-start budget. With `warmup_requests = 1`, the count is
/// served on the subscription and the trace's first generation still
/// warm-starts on the overflow lane.
#[tokio::test]
async fn char_count_tokens_never_consumes_warm_start() {
    let caps = Captures::default();
    let generation: Responder = Arc::new(|_auth: String, _idx| ok_json());
    let count: Responder = Arc::new(|_auth: String, _idx| count_tokens_json());
    let upstream = TestServer::start(
        programmable_upstream(caps.clone(), "/v1/messages", generation).merge(
            programmable_upstream(caps.clone(), "/v1/messages/count_tokens", count),
        ),
    )
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 1,
        warmup_ms: 60_000,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let trace = "host/wt/count-warm-session/agent";

    let counted = client
        .post(format!("{}/v1/messages/count_tokens", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", trace)
        .body(r#"{"model":"claude-fable-5","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(counted.status(), 200);
    let _ = counted.bytes().await;
    assert_eq!(caps.len(), 1);
    assert_eq!(
        caps.auth(0),
        format!("Bearer {TOKEN_A}"),
        "the count is served on the subscription, not warm-started onto the paid lane"
    );
    assert_eq!(state.reserved_today_usd("api-overflow"), 0.0);
    assert_eq!(state.account_spend_today_usd("api-overflow"), 0.0);

    let generated = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", trace)
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(generated.status(), 200);
    let _ = generated.bytes().await;
    assert_eq!(caps.len(), 2);
    assert_eq!(
        caps.auth(1),
        "Bearer sk-overflow",
        "the count spent no warm-start budget, so the first generation still warm-starts"
    );
}

/// When the ONLY lane is the overflow account and its daily budget is already
/// too small to reserve, the request is rejected BEFORE any upstream dispatch
/// and the client gets the honest-429 shape.
#[tokio::test]
async fn char_over_budget_overflow_rejected_then_honest_429() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| ok_json());
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 0.0000001, // below any real reservation
        warmup_requests: 5,
        warmup_ms: 60_000,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![apikey_account(
            "api-overflow",
            "sk-overflow",
            Some(upstream.url()),
        )],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(
        resp.status(),
        429,
        "over-budget with no other lane → honest 429"
    );
    assert!(
        resp.headers().get("retry-after").is_some(),
        "honest 429 carries Retry-After"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "rate_limit_error");
    assert_eq!(
        caps.len(),
        0,
        "over-budget request is rejected before any upstream dispatch"
    );
}

/// DEF-136: `emergency_ceiling_usd = Some(0.0)` is the operator's explicit
/// "paid dispatch disabled" decision. Before this fix the key was validated at
/// load and read by nothing, so an operator who set it still paid. The
/// subscription exhausts and the request must NOT reach the metered lane.
#[tokio::test]
async fn char_emergency_ceiling_zero_disables_the_paid_lane() {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        // Generous daily budget, but the ceiling says paid dispatch is off.
        emergency_ceiling_usd: Some(0.0),
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 429, "no paid lane left → honest 429");
    for i in 0..caps.len() {
        assert_ne!(
            caps.auth(i),
            "Bearer sk-overflow",
            "attempt {i} reached the metered lane despite a zero emergency ceiling"
        );
    }
}

/// CAP-007: an operator may keep a premium family off the metered lane. This is
/// opt-in precisely because it trades A15's never-bottom-out guarantee for cost
/// control — with `fable` excluded the exhausted request must hard-429 rather
/// than bill the $10/$50 tier.
#[tokio::test]
async fn char_excluded_family_never_spills_to_the_metered_lane() {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth == format!("Bearer {TOKEN_A}") {
            return Response::builder()
                .status(429)
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
                .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                ))
                .unwrap();
        }
        ok_json()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        excluded_model_families: vec!["fable".into()],
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // post_messages sends claude-fable-5.
    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 429, "excluded family does not spill");
    for i in 0..caps.len() {
        assert_ne!(
            caps.auth(i),
            "Bearer sk-overflow",
            "attempt {i} spilled an excluded family to the metered lane"
        );
    }
}

/// The metered lane may be dispatched AT MOST ONCE per client request.
///
/// This PINS AN INVARIANT THAT ALREADY HOLDS rather than adding a bound: every
/// retryable failure adds the account to `tried`, so the lane cannot be
/// re-picked within one request. Since BEY-7179 a replay-safe request's paid
/// 5xx rotates instead of returning as-is, and the request-level
/// `paid_lane_faulted` exclusion keeps the lane out even after a wait clears
/// `tried` (`tests/claude_pool_resilience.rs` proves that wait leg). Measured
/// across 50,280 August-2026 production request ids, exactly one produced more
/// than a single paid row.
///
/// The regression it guards is real: a 5xx arm that rotates without adding
/// the paid lane to `tried` lets one request bill the metered lane up to
/// `max_upstream_attempts` times, and this test goes red under exactly that
/// sabotage.
#[tokio::test]
async fn char_metered_lane_is_dispatched_at_most_once_per_request() {
    let reset_5h = now_secs() + 900;
    let caps = Captures::default();
    // Every subscription account exhausts; the metered lane 500s.
    let responder: Responder = Arc::new(move |auth: String, _idx| {
        if auth.is_empty() {
            return Response::builder()
                .status(500)
                .body(Body::from(r#"{"type":"error"}"#))
                .unwrap();
        }
        Response::builder()
            .status(429)
            .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
            .header("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string())
            .header("anthropic-ratelimit-unified-5h-status", "exhausted")
            .body(Body::from(
                r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        // Deliberately generous: the bound under test is structural, not budgetary.
        daily_budget_usd: 1_000.0,
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let _ = post_messages(&client, &proxy).await;

    let metered = (0..caps.len())
        .filter(|i| caps.auth(*i) == "Bearer sk-overflow")
        .count();
    assert_eq!(
        metered, 1,
        "one client request reached the metered lane {metered} times"
    );
}

/// Warm-start: a trace's first N prompts prefer the overflow lane, then
/// graduate to the subscription lane once the warmup budget is spent.
#[tokio::test]
async fn char_warm_start_prefers_overflow_then_graduates() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| ok_json());
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 2,
        warmup_ms: 60_000,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Same trace across all three requests — warm-start is keyed per trace.
    let trace = "host/wt/warm-session/agent";
    for _ in 0..3 {
        let resp = client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .header("x-throttle-trace", trace)
            .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let _ = resp.bytes().await;
    }

    assert_eq!(caps.len(), 3);
    // First two prompts warm-start onto the paid overflow lane (API-key Bearer)...
    assert_eq!(
        caps.auth(0),
        "Bearer sk-overflow",
        "warm prompt 1 → overflow"
    );
    assert_eq!(
        caps.auth(1),
        "Bearer sk-overflow",
        "warm prompt 2 → overflow"
    );
    // ...the third graduates to the subscription lane (Bearer OAuth token).
    assert_eq!(
        caps.auth(2),
        format!("Bearer {TOKEN_A}"),
        "prompt 3 graduates to the subscription lane"
    );
    assert_eq!(
        caps.header(2, "x-api-key"),
        "",
        "graduated prompt carries no second credential"
    );
}

// ===========================================================================
// F2. Claude sticky affinity (BEY-7211, 0.6.58 WP-8 step 2)
// ===========================================================================

/// One conversation: the fingerprint (system, first user turn, tools) is the
/// same on every turn, so every turn reads and refreshes one binding.
const AFFINITY_CONVERSATION: &str = r#"{"model":"claude-fable-5","max_tokens":8,"system":"You are the affinity fixture","messages":[{"role":"user","content":"keep my prefix warm"}]}"#;

async fn post_conversation(client: &Client, proxy: &TestServer, body: &str) -> reqwest::Response {
    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(body.to_owned())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response
}

fn conversation_fp() -> String {
    throttle::router::fingerprint(AFFINITY_CONVERSATION.as_bytes())
        .expect("the fixture conversation has a fingerprint")
}

/// A conversation that returns inside the sticky TTL of its LAST success
/// lands on the same account, even past the TTL of its first pick; a cooling
/// or exhausted bound account never wins, and the binding follows the
/// account that actually served. Detector: before BEY-7211 the binding
/// expired `sticky_ttl_ms` after the first pick and a hit never refreshed it,
/// so turn 3 here re-entered the carousel and landed on acct-2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_claude_sticky_slides_on_success_and_survives_gap_unless_cooling_or_exhausted() {
    let caps = Captures::default();
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        Arc::new(|_, _| ok_json()),
    ))
    .await;
    let mut cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    cfg.server.sticky_ttl_ms = 2_000;
    cfg.server.burst_rpm_limit = 0;
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let fp = conversation_fp();
    let bearer_a = format!("Bearer {TOKEN_A}");
    let bearer_b = format!("Bearer {TOKEN_B}");

    // Turn 1 at t=0: the carousel places the conversation on acct-1.
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    assert_eq!(caps.auth(0), bearer_a);
    assert_eq!(state.get_sticky(&fp).as_deref(), Some("acct-1"));

    // Turn 2 at ~1.2 s: a sticky hit that slides the deadline to ~3.2 s.
    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    assert_eq!(caps.auth(1), bearer_a);

    // Turn 3 at ~2.4 s: past the first pick's 2 s deadline, inside the slid
    // one. The returning session lands on the same account.
    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    assert_eq!(
        caps.auth(2),
        bearer_a,
        "a session returning inside the TTL of its last success keeps its account"
    );

    // A cooling bound account is never forced; the binding moves with the
    // account that served.
    state.set_cooldown("acct-1", 60_000);
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    assert_eq!(caps.auth(3), bearer_b, "a cooling binding never wins");
    assert_eq!(state.get_sticky(&fp).as_deref(), Some("acct-2"));

    // An exhausted bound account is never forced either.
    let now = now_secs();
    state.update_rate_limits(
        "acct-2",
        RateLimitInfo {
            utilization_7d: Some(1.0),
            status_7d: Some("rejected".to_owned()),
            reset_7d: Some(now + 35 * 60 * 60),
            updated_ms: now * 1_000,
            ..Default::default()
        },
    );
    state.set_cooldown("acct-1", 0);
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    assert_eq!(caps.auth(4), bearer_a, "an exhausted binding never wins");
    assert_eq!(state.get_sticky(&fp).as_deref(), Some("acct-1"));
    assert_eq!(caps.len(), 5);
}

/// Warm-start dispatches the session's first prompt on the paid lane. The
/// subscription pick it computed alongside is unused, so it must leave no
/// sticky binding; the graduated prompt then records the account that
/// actually served. Detector: before BEY-7211 the selector wrote the binding
/// for acct-1 at pick time, while the request was served by the paid lane.
#[tokio::test]
async fn char_claude_warm_start_records_no_sticky_for_the_unused_subscription_pick() {
    let caps = Captures::default();
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        Arc::new(|_, _| ok_json()),
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 1,
        warmup_ms: 60_000,
        ..ApiOverflowConfig::default()
    };
    let cfg = overflow_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", "sk-overflow", Some(upstream.url())),
        ],
        overflow,
    );
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let fp = conversation_fp();
    let trace = "host/wt/affinity-warm-session/agent";

    let send = || {
        client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .header("x-throttle-trace", trace)
            .body(AFFINITY_CONVERSATION)
            .send()
    };
    let warm = send().await.unwrap();
    assert_eq!(warm.status(), 200);
    let _ = warm.bytes().await;
    assert_eq!(
        caps.auth(0),
        "Bearer sk-overflow",
        "the warm prompt is paid"
    );
    assert_eq!(
        state.get_sticky(&fp),
        None,
        "warm-start must not record a binding for the subscription it did not use"
    );

    let graduated = send().await.unwrap();
    assert_eq!(graduated.status(), 200);
    let _ = graduated.bytes().await;
    assert_eq!(caps.auth(1), format!("Bearer {TOKEN_A}"));
    assert_eq!(
        state.get_sticky(&fp).as_deref(),
        Some("acct-1"),
        "the binding names the account that actually served"
    );
}

/// Upstream for the Claude yield fixture: a request whose body names a
/// blocker is held (keeping its admission slot) until the test adds a
/// permit; everything else answers at once.
fn blocker_gated_claude_upstream(caps: Captures, release: Arc<tokio::sync::Semaphore>) -> Router {
    Router::new().route(
        "/v1/messages",
        post(move |req: Request| {
            let caps = caps.clone();
            let release = release.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let blocker = body.windows(7).any(|window| window == b"blocker");
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                if blocker {
                    release.acquire().await.unwrap().forget();
                }
                ok_json()
            }
        }),
    )
}

/// Hold the home account's only admission slot with a pinned blocker.
async fn hold_home_slot(
    state: &StateStore,
    proxy: &TestServer,
    caps: &Captures,
    label: &str,
) -> tokio::task::JoinHandle<()> {
    let before = caps.len();
    state.set_pinned(Some("claude/home".to_owned()));
    let url = proxy.url();
    let body = format!(
        r#"{{"model":"claude-fable-5","max_tokens":8,"messages":[{{"role":"user","content":"{label} blocker"}}]}}"#
    );
    let blocker = tokio::spawn(async move {
        let _ = isolated_install_identity::managed_client()
            .post(format!("{url}/v1/messages"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await;
    });
    for _ in 0..300 {
        if caps.len() > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(caps.len(), before + 1, "the blocker holds the home slot");
    assert_eq!(caps.auth(before), format!("Bearer {TOKEN_A}"));
    state.set_pinned(None);
    blocker
}

/// DEF-565 D2 on the Claude loop (BEY-7211): a conversation whose sticky
/// account is admission-saturated waits for it up to `affinity_yield_ms`
/// instead of leaving at once, is served there when the slot frees inside
/// that patience, and past it yields to an idle sibling and rebinds there.
/// Detector: before BEY-7211 the saturated sticky account was excluded on
/// the first failed acquire, so phase A was served by the sibling at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_claude_saturated_sticky_waits_affinity_yield_then_rebinds() {
    let caps = Captures::default();
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let upstream =
        TestServer::start(blocker_gated_claude_upstream(caps.clone(), release.clone())).await;
    let mut cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("claude/home", TOKEN_A),
            oauth_account("claude/sib", TOKEN_B),
        ],
    );
    cfg.server.burst_rpm_limit = 0;
    cfg.server.request_timeout_secs = 30;
    let tc = &mut cfg.pools.claude.traffic_control;
    tc.queue_wait_ms = 3_000;
    tc.subscription_wait_ms = 50;
    tc.affinity_yield_ms = 600;
    tc.initial_account_concurrency = 1;
    tc.max_account_concurrency = 1;
    tc.initial_rpm_per_account = 600;
    tc.max_rpm_per_account = 600;
    // The waiting turn must hold a pool permit and reach the admission arm;
    // a pool-level queue would hide the bound-slot decision under test.
    tc.max_in_flight = 8;
    tc.max_in_flight_per_trace = 8;
    tc.queue_capacity = 256;
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let fp = conversation_fp();
    let bearer_home = format!("Bearer {TOKEN_A}");
    let bearer_sib = format!("Bearer {TOKEN_B}");

    // Seed: the carousel places the conversation on claude/home.
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    assert_eq!(caps.auth(0), bearer_home);
    assert_eq!(state.get_sticky(&fp).as_deref(), Some("claude/home"));

    // Phase A: the home slot frees inside the patience window.
    let blocker = hold_home_slot(&state, &proxy, &caps, "phase-a").await;
    let releaser = {
        let release = release.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            release.add_permits(1);
        })
    };
    let started = now_ms();
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    let waited = now_ms().saturating_sub(started);
    releaser.await.unwrap();
    blocker.await.unwrap();
    assert_eq!(
        caps.auth(2),
        bearer_home,
        "a saturated sticky account is waited on, not dropped (served after {waited}ms)"
    );
    assert!(
        waited >= 150,
        "the turn waited for the bound slot (took {waited}ms)"
    );
    assert_eq!(state.get_sticky(&fp).as_deref(), Some("claude/home"));

    // Phase B: the home slot stays held past the patience window.
    let blocker = hold_home_slot(&state, &proxy, &caps, "phase-b").await;
    let started = now_ms();
    let _ = post_conversation(&client, &proxy, AFFINITY_CONVERSATION)
        .await
        .bytes()
        .await;
    let yielded = now_ms().saturating_sub(started);
    assert_eq!(
        caps.auth(4),
        bearer_sib,
        "past affinity_yield_ms the turn yields to the idle sibling"
    );
    assert!(
        yielded >= 550,
        "the yield honored its bounded patience first (took {yielded}ms)"
    );
    assert!(
        yielded < 2_500,
        "the yield came well before the parking deadline (took {yielded}ms)"
    );
    assert_eq!(
        state.get_sticky(&fp).as_deref(),
        Some("claude/sib"),
        "the binding moved with the serving account"
    );
    release.add_permits(1);
    blocker.await.unwrap();
}

// ===========================================================================
// G. honest-429 shape — the Anthropic construction site
// ===========================================================================

/// The Anthropic all-exhausted honest-429: exactly 429 + Retry-After (1..=30) +
/// a rate_limit_error body. Pins the construction site the refactor consolidates.
#[tokio::test]
async fn char_anthropic_honest_429_shape() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| {
        Response::builder()
            .status(429)
            .header("retry-after", "2")
            .body(Body::from(
                r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
            ))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        responder,
    ))
    .await;
    let cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = post_messages(&client, &proxy).await;
    assert_eq!(resp.status(), 429);
    let retry_after: u64 = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("honest 429 sets Retry-After");
    assert!(
        (1..=30).contains(&retry_after),
        "Retry-After is clamped to 1..=30s (got {retry_after})"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "rate_limit_error");
    assert!(
        caps.len() >= 1,
        "the account was tried before the pool was declared exhausted"
    );
}

// ===========================================================================
// H. Codex honest-429 shape — over-budget rejection (construction site 3272/3378)
// ===========================================================================

fn codex_account(name: &str, key: &str, upstream_url: String) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "api-overflow".into(),
        provider: Provider::OpenAIApi,
        credential: Some(Credential::Apikey { key: key.into() }),
        broker_lease: None,
        upstream_url: Some(upstream_url),
        model: None,
    }
}

/// The Codex over-budget rejection returns the same honest-429 shape (429 +
/// Retry-After + rate_limit_error) with no upstream dispatch.
#[tokio::test]
async fn char_codex_over_budget_honest_429_shape() {
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_auth: String, _idx| {
        Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(Body::from("event: response.completed\ndata: {}\n\n"))
            .unwrap()
    });
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/backend-api/codex/responses",
        responder,
    ))
    .await;
    let overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("codex/overflow".into()),
        daily_budget_usd: 0.0000001,
        ..ApiOverflowConfig::default()
    };
    let mut pools = PoolsConfig::default();
    pools.codex.overflow = overflow.clone();
    pools.codex.traffic_control.queue_wait_ms = 1_200;
    let cfg = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            max_startup_wait_ms: 0,
            request_timeout_secs: 2,
            ..ServerConfig::default()
        },
        accounts: vec![codex_account("codex/overflow", "sk-codex", upstream.url())],
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: overflow,
        schema_version: 2,
        pools,
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    let retry_after: u64 = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("codex honest 429 sets Retry-After");
    assert_eq!(
        retry_after, 60,
        "over-budget codex rejection uses Retry-After: 60"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "rate_limit_error");
    assert_eq!(caps.len(), 0, "rejected before upstream dispatch");
}

/// DEF-596 production-path detector: the last-resort sweep must reserve the
/// same full admission contract dispatch consumes. A lane with four open
/// concurrency slots but no RPM token used to win the concurrency-only sweep,
/// lose the later acquire, and consume the request's one sweep while a calm
/// sibling could really serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_claude_last_resort_skips_false_concurrency_headroom_and_serves_sibling() {
    let caps = Captures::default();
    let upstream = TestServer::start(programmable_upstream(
        caps.clone(),
        "/v1/messages",
        Arc::new(|_, _| ok_json()),
    ))
    .await;
    // Put the RPM-depleted account last: the predecessor `max_by` chose the
    // last equal-headroom candidate, making the false sweep hit deterministic.
    let mut cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("claude/calm", TOKEN_B),
            oauth_account("claude/depleted", TOKEN_A),
        ],
    );
    cfg.server.burst_rpm_limit = 1;
    let tc = &mut cfg.pools.claude.traffic_control;
    tc.queue_wait_ms = 500;
    tc.subscription_wait_ms = 100;
    tc.initial_account_concurrency = 4;
    tc.max_account_concurrency = 4;
    tc.initial_rpm_per_account = 1;
    tc.max_rpm_per_account = 1;

    let state = StateStore::new_empty();
    // The production ledger already has an AccountState row for every attached
    // subscription. Seed that same shape here: burst_windows alone are not an
    // account-name authority for routing_snapshot, so omitting these rows would
    // make the router treat both names as unseen/fresh and bypass the premise.
    state.set_cooldown("claude/depleted", 0);
    state.set_cooldown("claude/calm", 0);
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Drain the depleted lane's three-token burst bucket while returning all
    // four concurrency slots. Pinning is a routing preference only and does
    // not bypass the authoritative admission acquire.
    state.set_pinned(Some("claude/depleted".to_owned()));
    for _ in 0..3 {
        let response = post_messages(&client, &proxy).await;
        assert_eq!(response.status(), 200);
        let _ = response.bytes().await.unwrap();
    }
    // Give the calm lane one recent request too. The burst ceiling now keeps
    // both lanes out of ordinary strategy selection, forcing the real
    // wait/deadline/last-resort serve path; calm still owns two RPM tokens.
    state.set_pinned(Some("claude/calm".to_owned()));
    let response = post_messages(&client, &proxy).await;
    assert_eq!(response.status(), 200);
    let _ = response.bytes().await.unwrap();
    // Plant the exact production-owned burst facts explicitly so the detector
    // cannot pass through ordinary strategy selection if response-completion
    // scheduling changes. The last-resort sweep deliberately drops this soft
    // routing gate, while still requiring the real limiter reservation.
    state.record_request_burst("claude/depleted");
    state.record_request_burst("claude/calm");
    state.set_pinned(None);
    let routing = state.routing_snapshot();
    assert!(
        routing.accounts["claude/depleted"].burst_request_count >= 1
            && routing.accounts["claude/calm"].burst_request_count >= 1,
        "both lanes must be excluded from ordinary strategy selection"
    );

    let started = now_ms();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        post_messages(&client, &proxy),
    )
    .await
    .expect("the last-resort path must finish inside its parking envelope");
    let elapsed = now_ms().saturating_sub(started);
    assert_eq!(
        response.status(),
        200,
        "a false concurrency-only sweep hit must not mint 429 while the calm sibling can acquire"
    );
    assert!(
        elapsed >= 400,
        "the fixture must reach the parking-deadline sweep instead of ordinary selection (elapsed {elapsed}ms)"
    );
    assert_eq!(caps.len(), 5, "the final request reached a real upstream");
    assert_eq!(
        caps.auth(4),
        format!("Bearer {TOKEN_B}"),
        "the carried reservation dispatches through the calm sibling"
    );
}

// ===========================================================================
// I. Codex admission deadline (N2) — a codex account that is available but
//    admission-saturated (its AIMD slot is full) must NOT pin the pool permit:
//    the try_acquire-fail arm has to honor `codex_wait_deadline_ms` and return
//    an honest 429 + release the permit, mirroring the overflow arm.
// ===========================================================================

/// A codex SUBSCRIPTION account (OAuth, `Provider::OpenAI`) — routed through the
/// AIMD admission `try_acquire` path (the API-key overflow lane bypasses it).
fn codex_sub_account(name: &str, token: &str, upstream_url: String) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "plus".into(),
        provider: Provider::OpenAI,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: token.into(),
            refresh_token: "serveloop-codex-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: Some("codex-workspace".into()),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream_url),
        model: None,
    }
}

/// Codex config with a SHORT parking budget so the admission-deadline path
/// resolves in well under a second. Admission concurrency is fixed by the
/// combined app's fresh `AdmissionLimiter::new()` (initial = 2), so two parked
/// blockers pin both slots; the pool `max_in_flight` is generous so the
/// saturated request still gets a pool permit and reaches the admission arm.
fn codex_saturation_cfg(accounts: Vec<AccountConfig>) -> Config {
    let mut pools = PoolsConfig::default();
    {
        let tc = &mut pools.codex.traffic_control;
        tc.queue_wait_ms = 500; // short pre-forward parking deadline
        tc.subscription_wait_ms = 100; // fast park iterations
        tc.queue_capacity = 256;
        tc.max_in_flight = 8; // the saturated request still gets a pool permit
        tc.max_in_flight_per_trace = 8;
        // Pin the cold-start floor these fixtures reason about (two blockers
        // pin both slots) so a future default raise cannot silently shift the
        // saturation premise.
        tc.initial_account_concurrency = 2;
        tc.initial_rpm_per_account = 10;
    }
    Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            max_startup_wait_ms: 0,
            burst_rpm_limit: 0, // never RPM-pace the account out of selection
            routing_strategy: RoutingStrategy::Carousel,
            request_timeout_secs: 30,
            ..ServerConfig::default()
        },
        accounts,
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 2,
        pools,
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

/// Upstream that records each request then BLOCKS the forward until released —
/// so an admitted request keeps its AIMD slot (and pool permit) held.
fn blocking_codex_upstream(caps: Captures, release: Arc<tokio::sync::Notify>) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let caps = caps.clone();
            let release = release.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                // Hold the admission slot for the whole test.
                release.notified().await;
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from("event: response.completed\ndata: {}\n\n"))
                    .unwrap()
            }
        }),
    )
}

/// Upstream that records each request and responds immediately with a
/// completed Responses stream — the idle sibling in the DEF-565 fixtures.
fn fast_codex_upstream(caps: Captures) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let caps = caps.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from("event: response.completed\ndata: {}\n\n"))
                    .unwrap()
            }
        }),
    )
}

/// Upstream that refuses ONE model with the byte-exact ChatGPT entitlement body
/// production relayed on 2026-09-05 (GPT-6 Astra rollout lag; the shape
/// `is_codex_entitlement_denial` classifies) and serves every other model
/// immediately — the DEF-627 fixture. Reconstructed fidelity: the body comes
/// from `proxy.log`, not an operator capture.
fn model_gated_codex_upstream(caps: Captures, refused_model: &'static str) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let caps = caps.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let model = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v["model"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                if model == refused_model {
                    return Response::builder()
                        .status(400)
                        .header("content-type", "application/json")
                        .body(Body::from(format!(
                            "{{\"detail\":\"The '{refused_model}' model is not supported when using Codex with a ChatGPT account.\"}}"
                        )))
                        .unwrap();
                }
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from("event: response.completed\ndata: {}\n\n"))
                    .unwrap()
            }
        }),
    )
}

fn captured_model(caps: &Captures, i: usize) -> String {
    serde_json::from_slice::<serde_json::Value>(&caps.get(i).body)
        .ok()
        .and_then(|v| v["model"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Upstream that responds immediately while `hold` is false and blocks on
/// `release` while it is true — lets a fixture seed a soft affinity binding
/// with a completed request before saturating the same account.
fn gated_codex_upstream(
    caps: Captures,
    hold: Arc<std::sync::atomic::AtomicBool>,
    release: Arc<tokio::sync::Notify>,
) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let caps = caps.clone();
            let hold = hold.clone();
            let release = release.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                if hold.load(std::sync::atomic::Ordering::SeqCst) {
                    release.notified().await;
                }
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from("event: response.completed\ndata: {}\n\n"))
                    .unwrap()
            }
        }),
    )
}

fn parse_pool_metric(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let rest = line.strip_prefix(key)?;
        rest.split_whitespace()
            .next()?
            .parse::<f64>()
            .ok()
            .map(|v| v as u64)
    })
}

/// Poll `/metrics` until `throttle_pool_in_flight{pool="codex"}` reaches `want`
/// (or the poll budget elapses); return the last observed value.
async fn wait_codex_in_flight(client: &Client, proxy: &TestServer, want: u64) -> u64 {
    let mut last = u64::MAX;
    for _ in 0..100 {
        let text = client
            .get(format!("{}/metrics", proxy.url()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        last =
            parse_pool_metric(&text, "throttle_pool_in_flight{pool=\"codex\"}").unwrap_or(u64::MAX);
        if last == want {
            return last;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    last
}

/// N2: a codex account that is available but whose AIMD admission slots are all
/// held must return an honest 429 by the parking deadline AND release its pool
/// permit — not spin `subscription_wait_ms`/`continue` forever pinning the slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_admission_saturated_releases_permit_by_deadline() {
    let caps = Captures::default();
    let release = Arc::new(tokio::sync::Notify::new());
    let upstream = TestServer::start(blocking_codex_upstream(caps.clone(), release.clone())).await;
    let mut cfg = codex_saturation_cfg(vec![codex_sub_account(
        "codex/sub",
        "codex-token",
        upstream.url(),
    )]);
    cfg.pools.codex.fallback_models = vec!["gpt-5.6-sol".into()];
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Two blockers pin BOTH admission slots (the fresh limiter's initial
    // concurrency is 2) and stay parked in the forward for the whole test.
    let mut blockers = Vec::new();
    for _ in 0..2 {
        let url = proxy.url();
        blockers.push(tokio::spawn(async move {
            let _ = isolated_install_identity::managed_client()
                .post(format!("{url}/backend-api/codex/responses"))
                .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
                .send()
                .await;
        }));
    }
    // Wait until both forwards have reached upstream (both slots held).
    for _ in 0..300 {
        if caps.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        caps.len(),
        2,
        "both admission slots must be held before the saturated request"
    );

    // The saturated request: account available, admission full. It must return
    // an honest 429 by the parking deadline (~queue_wait_ms) and release its
    // pool permit — under the bug it spins forever and this times out.
    let started = now_ms();
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        client
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
            .send(),
    )
    .await
    .expect("BUG: admission-saturated codex request pinned the permit and never returned by the deadline")
    .unwrap();
    let elapsed = now_ms() - started;

    assert_eq!(
        resp.status(),
        429,
        "admission-saturated codex request returns an honest 429"
    );
    assert!(resp.headers().get("x-throttle-model-fallback").is_none());
    let retry_after: u64 = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("honest 429 sets Retry-After");
    assert!(
        (1..=30).contains(&retry_after),
        "Retry-After clamped to 1..=30s (got {retry_after})"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "rate_limit_error");
    assert!(
        elapsed < 3_000,
        "returned by the parking deadline, not pinned (took {elapsed}ms)"
    );
    assert_eq!(
        caps.len(),
        2,
        "the saturated request never forwarded upstream"
    );

    // The pool permit was released: only the two blockers still hold a slot.
    let in_flight = wait_codex_in_flight(&client, &proxy, 2).await;
    assert_eq!(
        in_flight, 2,
        "the saturated request released its pool permit past the deadline (in_flight={in_flight})"
    );

    // DEF-565 H3: with no sibling holding headroom, the mint carries the
    // sweep-empty typed reason on the status surface.
    let status = status_json(&client, &proxy).await;
    let sweep_empty = status["local_429_reasons"]["admission_saturated_sweep_empty"]
        .as_u64()
        .expect("typed local-429 reason counters are on /status");
    assert!(
        sweep_empty >= 1,
        "single-account saturation is an honest sweep-empty 429 (got {sweep_empty})"
    );

    release.notify_waiters();
    for b in blockers {
        let _ = b.await;
    }
}

/// DEF-565 H1 gate: while one account's admission slots are all held, an
/// unbound request must be served by the idle sibling instead of parking
/// behind the stable strategy pick and minting a local 429. Account order
/// puts the hot account last so `maximus` (a stable maximizer on equal cold
/// state) would re-pick it forever without the headroom partition and the
/// saturation memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_idle_headroom_serves_instead_of_local_429() {
    let hot_caps = Captures::default();
    let idle_caps = Captures::default();
    let release = Arc::new(tokio::sync::Notify::new());
    let hot_upstream =
        TestServer::start(blocking_codex_upstream(hot_caps.clone(), release.clone())).await;
    let idle_upstream = TestServer::start(fast_codex_upstream(idle_caps.clone())).await;
    let mut cfg = codex_saturation_cfg(vec![
        codex_sub_account("codex/idle", "codex-idle-token", idle_upstream.url()),
        codex_sub_account("codex/hot", "codex-hot-token", hot_upstream.url()),
    ]);
    cfg.server.routing_strategy = RoutingStrategy::Maximus;
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Saturate BOTH of codex/hot's cold-start admission slots with pinned,
    // parked forwards.
    state.set_pinned(Some("codex/hot".into()));
    let mut blockers = Vec::new();
    for _ in 0..2 {
        let url = proxy.url();
        blockers.push(tokio::spawn(async move {
            let _ = isolated_install_identity::managed_client()
                .post(format!("{url}/backend-api/codex/responses"))
                .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
                .send()
                .await;
        }));
    }
    for _ in 0..300 {
        if hot_caps.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(hot_caps.len(), 2, "both hot slots must be held first");
    state.set_pinned(None);

    // The gate: an unbound request completes on the idle sibling — no 429,
    // no parking out the deadline.
    let started = now_ms();
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    let elapsed = now_ms() - started;
    assert_eq!(
        resp.status(),
        200,
        "idle headroom must serve instead of a locally-minted 429 (H1)"
    );
    assert_eq!(idle_caps.len(), 1, "the idle sibling served the request");
    assert_eq!(
        hot_caps.len(),
        2,
        "nothing new was queued behind the hot account"
    );
    assert!(
        elapsed < 2_000,
        "served promptly, not parked out (took {elapsed}ms)"
    );

    release.notify_waiters();
    for b in blockers {
        let _ = b.await;
    }
}

/// DEF-627: an out-of-tier / not-yet-rolled-out MODEL refusal benches only that
/// `(account, model)` lane. The sibling serves the refused model, the refusing
/// account keeps serving the model it is entitled to, and the account-wide
/// cooldown is never written — the Astra pool grows as rollout completes
/// instead of every account leaving the whole pool for six hours.
/// Sabotage leg: restore `is_available` at any codex eligibility site (or the
/// account-wide `set_cooldown` in the `model_refused` arm) and step 2 fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_astra_refusal_benches_only_that_model_and_sibling_serves_sol() {
    codex_model_refusal_preserves_sibling_lanes(false).await;
}

async fn codex_model_refusal_preserves_sibling_lanes(paid_inventory: bool) {
    let a_caps = Captures::default();
    let b_caps = Captures::default();
    let a_upstream =
        TestServer::start(model_gated_codex_upstream(a_caps.clone(), "gpt-6-astra")).await;
    let b_upstream = TestServer::start(fast_codex_upstream(b_caps.clone())).await;
    let cfg = codex_saturation_cfg(vec![
        codex_sub_account("codex/a", "codex-a-token", a_upstream.url()),
        codex_sub_account("codex/b", "codex-b-token", b_upstream.url()),
    ]);
    let state = StateStore::new_empty();
    if paid_inventory {
        let key = throttle::codex_resources::physical_credential_key(
            cfg.accounts[0]
                .credential
                .as_ref()
                .unwrap()
                .as_oauth()
                .unwrap(),
        );
        state.update_codex_resource_snapshot(
            &key,
            throttle::state::CodexResourceSnapshot {
                plan_type: Some("pro".into()),
                primary: None,
                secondary: None,
                paid_credits: None,
                reset_credits_available: None,
                reset_credits: vec![],
                provider_limit_reached: false,
                observed_at_ms: now_ms(),
                auth_freshness: throttle::state::CodexAuthFreshness::Valid,
                last_error_code: None,
            },
        );
        state.record_codex_serve("codex/a", "gpt-6-astra");
    }
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let astra = json!({"model":"gpt-6-astra","input":"hi","stream":true});
    let sol = json!({"model":"gpt-5.6-sol","input":"hi","stream":true});

    // 1. Pinned to A, an Astra request is refused there, rotates, and is
    //    served by B — no client-visible failure.
    state.set_pinned(Some("codex/a".into()));
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&astra)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "the sibling serves the refused model");
    assert_eq!(a_caps.len(), 1, "A was asked once and refused");
    assert_eq!(b_caps.len(), 1, "B served the Astra request");
    assert_eq!(captured_model(&b_caps, 0), "gpt-6-astra");
    assert!(
        state.is_available("codex/a"),
        "a model refusal must not bench the whole account (DEF-627)"
    );
    assert!(
        !state.is_available_for_model("codex/a", "gpt-6-astra"),
        "the (account, model) lane is benched"
    );
    assert!(
        state.is_available_for_model("codex/a", "gpt-5.6-sol"),
        "every other model lane on A stays open"
    );

    // 2. Still pinned to A, a Sol request is served BY A: the account never
    //    left the pool.
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&sol)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(a_caps.len(), 2, "A served the Sol request");
    assert_eq!(captured_model(&a_caps, 1), "gpt-5.6-sol");
    assert_eq!(b_caps.len(), 1, "B was not consulted for Sol");

    // 3. STILL pinned to A — the strongest routing preference there is — a
    //    second Astra request never re-probes A inside the bench horizon: the
    //    model axis outranks the pin and the request goes straight to B.
    //    (Without the DEF-627 exclusion the pin re-selects A, A refuses again,
    //    and A's capture count reaches three.)
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&astra)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        a_caps.len(),
        2,
        "A is not re-probed for Astra inside the horizon"
    );
    assert_eq!(b_caps.len(), 2, "B served the second Astra request");
    state.set_pinned(None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_fresh_paid_inventory_prevents_false_account_lapse() {
    codex_model_refusal_preserves_sibling_lanes(true).await;
}

/// DEF-627 / P4: when EVERY paid, healthy account is benched for the requested
/// model, the pool is model-lane dry, not capacity dry. With
/// `fallback_models` configured the request is downgraded and served; without
/// it the client receives the buffered upstream entitlement diagnostic, never
/// a locally minted 429 that invites an identical retry. A later turn inside
/// the bench (no buffered upstream response) gets the terminal 404
/// `model_not_found` with no `Retry-After`, never a `capacity_wait` carrying
/// the ~30 min model bench (BEY-7181 review fix).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_astra_lane_dry_falls_back_to_sol_only_when_configured() {
    for configured in [true, false] {
        let a_caps = Captures::default();
        let b_caps = Captures::default();
        let a_upstream =
            TestServer::start(model_gated_codex_upstream(a_caps.clone(), "gpt-6-astra")).await;
        let b_upstream =
            TestServer::start(model_gated_codex_upstream(b_caps.clone(), "gpt-6-astra")).await;
        let mut cfg = codex_saturation_cfg(vec![
            codex_sub_account("codex/a", "codex-a-token", a_upstream.url()),
            codex_sub_account("codex/b", "codex-b-token", b_upstream.url()),
        ]);
        if configured {
            cfg.pools.codex.fallback_models = vec!["gpt-5.6-sol".into()];
        }
        let state = StateStore::new_empty();
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let resp = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6-astra","input":"hi","stream":true}))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        assert_eq!(
            resp.headers()
                .get("x-throttle-model-fallback")
                .map(|v| v.to_str().unwrap()),
            configured.then_some("gpt-5.6-sol")
        );
        let body = resp.text().await.unwrap_or_default();
        let served_models: Vec<String> = (0..a_caps.len())
            .map(|i| captured_model(&a_caps, i))
            .chain((0..b_caps.len()).map(|i| captured_model(&b_caps, i)))
            .collect();
        assert!(
            !state.is_available_for_model("codex/a", "gpt-6-astra")
                && !state.is_available_for_model("codex/b", "gpt-6-astra"),
            "both accounts are benched for Astra only"
        );
        assert!(
            state.is_available("codex/a") && state.is_available("codex/b"),
            "neither account left the pool"
        );
        if configured {
            assert_eq!(status, 200, "configured fallback serves the downgrade");
            assert_eq!(
                served_models
                    .iter()
                    .filter(|m| m.as_str() == "gpt-5.6-sol")
                    .count(),
                1,
                "exactly one Sol forward served the request: {served_models:?}"
            );
            // Even an unmapped presented turn key forbids a downgrade.
            let captures_before = a_caps.len() + b_caps.len();
            let response = isolated_install_identity::managed_client()
                .post(format!("{}/backend-api/codex/responses", proxy.url()))
                .header("x-codex-turn-state", "unmapped-strict-turn")
                .json(&json!({"model":"gpt-6-astra","input":"hi","stream":true}))
                .send()
                .await
                .unwrap();
            // No downgrade, and the model-lane-dry pool is the terminal model
            // outcome rather than a capacity wait on the model bench.
            assert_eq!(response.status(), 404);
            assert!(response
                .headers()
                .get("x-throttle-model-fallback")
                .is_none());
            assert!(response.headers().get("retry-after").is_none());
            let refusal: serde_json::Value = response.json().await.unwrap();
            assert_eq!(refusal["error"]["code"], "model_not_found");
            assert_eq!(a_caps.len() + b_caps.len(), captures_before);
        } else {
            assert_eq!(
                status, 400,
                "no fallback: the upstream entitlement diagnostic is returned, not a local 429"
            );
            assert!(
                body.contains("not supported when using Codex"),
                "diagnostic body relayed: {body}"
            );
            assert!(
                served_models.iter().all(|m| m.as_str() == "gpt-6-astra"),
                "no silent downgrade without configuration: {served_models:?}"
            );
            let response = isolated_install_identity::managed_client()
                .post(format!("{}/backend-api/codex/responses", proxy.url()))
                .json(&json!({"model":"gpt-6-astra","input":"next turn","stream":true}))
                .send()
                .await
                .unwrap();
            // An existing bench has no buffered upstream response: the next
            // turn gets the terminal model outcome the pinned client maps to
            // `ModelNotFound`, never a 429 whose Retry-After is the ~30 min
            // model bench (BEY-7181 review fix).
            assert_eq!(
                response.status(),
                404,
                "a model-lane-dry pool is a model outcome, not a capacity 429"
            );
            assert!(
                response.headers().get("retry-after").is_none(),
                "no Retry-After for a model outcome, let alone the hour-scale bench"
            );
            assert_eq!(
                response
                    .headers()
                    .get("x-should-retry")
                    .map(|v| v.to_str().unwrap()),
                Some("false")
            );
            let refusal: serde_json::Value = response.json().await.unwrap();
            assert_eq!(refusal["error"]["code"], "model_not_found");
            assert_eq!(refusal["error"]["type"], "invalid_request_error");
            assert_eq!(refusal["error"]["reason"], "model_entitlement");
            assert!(refusal["error"].get("retry_after_seconds").is_none());
            assert_eq!(a_caps.len() + b_caps.len(), 2);
            let status = status_json(&isolated_install_identity::managed_client(), &proxy).await;
            assert!(
                status["local_429_reasons"]["model_entitlement"]
                    .as_u64()
                    .unwrap()
                    >= 1
            );
        }
    }
}

/// DEF-565 D2: a soft session binding whose home account is admission-
/// saturated yields to an idle sibling after `affinity_yield_ms` and the
/// session rebinds there; the strict-turn contract twin
/// (`codex_turn_state_affinity_is_strict_and_does_not_fail_over_codex` in
/// characterization_codex.rs) stays byte-unmodified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_soft_affinity_yields_to_idle_sibling_after_patience() {
    let hot_caps = Captures::default();
    let idle_caps = Captures::default();
    let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release = Arc::new(tokio::sync::Notify::new());
    let hot_upstream = TestServer::start(gated_codex_upstream(
        hot_caps.clone(),
        hold.clone(),
        release.clone(),
    ))
    .await;
    let idle_upstream = TestServer::start(fast_codex_upstream(idle_caps.clone())).await;
    let mut cfg = codex_saturation_cfg(vec![
        codex_sub_account("codex/idle", "codex-idle-token", idle_upstream.url()),
        codex_sub_account("codex/hot", "codex-hot-token", hot_upstream.url()),
    ]);
    cfg.pools.codex.traffic_control.affinity_yield_ms = 150;
    cfg.pools.codex.traffic_control.queue_wait_ms = 2_000;
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Seed the soft binding: a completed request on codex/hot binds the
    // session there.
    state.set_pinned(Some("codex/hot".into()));
    let seed = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "yield-session")
        .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), 200);
    assert_eq!(hot_caps.len(), 1, "the binding seeded on codex/hot");

    // Saturate both of codex/hot's slots with parked forwards.
    hold.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut blockers = Vec::new();
    for _ in 0..2 {
        let url = proxy.url();
        blockers.push(tokio::spawn(async move {
            let _ = isolated_install_identity::managed_client()
                .post(format!("{url}/backend-api/codex/responses"))
                .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
                .send()
                .await;
        }));
    }
    for _ in 0..300 {
        if hot_caps.len() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(hot_caps.len(), 3, "both hot slots must be held");
    state.set_pinned(None);

    // The bound request waits out its bounded patience, yields, and is served
    // by the idle sibling instead of parking to a 429.
    let started = now_ms();
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "yield-session")
        .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    let elapsed = now_ms() - started;
    assert_eq!(resp.status(), 200, "soft-bound request must yield, not 429");
    assert_eq!(
        idle_caps.len(),
        1,
        "the idle sibling served the yielded request"
    );
    assert!(
        elapsed >= 150,
        "the yield honored its bounded patience first (took {elapsed}ms)"
    );
    assert!(
        elapsed < 1_800,
        "yielded well before the parking deadline (took {elapsed}ms)"
    );

    // The session rebound: the next bound request goes straight to the
    // sibling with no patience wait.
    let started = now_ms();
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "yield-session")
        .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    let rebind_elapsed = now_ms() - started;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        idle_caps.len(),
        2,
        "the rebound session stays on the sibling"
    );
    assert!(
        rebind_elapsed < 150,
        "no second patience wait after rebinding (took {rebind_elapsed}ms)"
    );

    release.notify_waiters();
    for b in blockers {
        let _ = b.await;
    }
}

/// DEF-572 step 4 fixture: production-shaped NEAR-CAP evidence. Status stays
/// "allowed" with high utilization and a FUTURE reset — exactly what the
/// provider reports before exhaustion (status flips only at util 1.0), so
/// these fixtures are not more capable than reality.
fn near_cap_7d(util: f64) -> RateLimitInfo {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test host clock follows the Unix epoch")
        .as_secs();
    RateLimitInfo {
        utilization_7d: Some(util),
        status_7d: Some("allowed".to_owned()),
        reset_7d: Some(now + 200_000),
        updated_ms: now * 1_000,
        ..Default::default()
    }
}

/// DEF-572 step 4 (D): a SOFT session binding whose account crossed the
/// near-cap threshold drains to a cooler sibling at the next turn boundary
/// and the session rebinds there — the utilization axis the binding
/// lifecycle never had (bound sessions used to ride an account to 100%
/// weekly utilization and wedge strict turns, DEF-571's failure mode).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_near_cap_binding_rebinds_at_turn_boundary() {
    let hot_caps = Captures::default();
    let fresh_caps = Captures::default();
    let hot_upstream = TestServer::start(fast_codex_upstream(hot_caps.clone())).await;
    let fresh_upstream = TestServer::start(fast_codex_upstream(fresh_caps.clone())).await;
    let cfg = codex_saturation_cfg(vec![
        codex_sub_account("codex/hot", "codex-hot-token", hot_upstream.url()),
        codex_sub_account("codex/fresh", "codex-fresh-token", fresh_upstream.url()),
    ]);
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let body = json!({"model":"gpt-5.4","input":"hi","stream":true});

    // Seed the soft binding on codex/hot.
    state.set_pinned(Some("codex/hot".into()));
    let seed = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "drain-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), 200);
    assert_eq!(hot_caps.len(), 1);
    state.set_pinned(None);

    // The bound account crosses the drain threshold (production shape:
    // status allowed, util 95%, future reset).
    state.update_rate_limits("codex/hot", near_cap_7d(0.95));

    // Next SOFT turn boundary: the session drains to the cooler sibling.
    let drained = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "drain-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(drained.status(), 200, "a drain must serve, never refuse");
    assert_eq!(
        fresh_caps.len(),
        1,
        "the near-cap binding drained to the cooler sibling"
    );
    assert_eq!(hot_caps.len(), 1, "the hot account was not re-selected");

    // The rebind is complete: the next request goes straight to the sibling.
    let rebound = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "drain-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(rebound.status(), 200);
    assert_eq!(fresh_caps.len(), 2, "the session stays on the sibling");
}

/// DEF-572 step 4 (S): below the threshold the binding holds — the drain
/// gate is a threshold, not a preference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_below_threshold_binding_holds() {
    let hot_caps = Captures::default();
    let fresh_caps = Captures::default();
    let hot_upstream = TestServer::start(fast_codex_upstream(hot_caps.clone())).await;
    let fresh_upstream = TestServer::start(fast_codex_upstream(fresh_caps.clone())).await;
    let cfg = codex_saturation_cfg(vec![
        codex_sub_account("codex/hot", "codex-hot-token", hot_upstream.url()),
        codex_sub_account("codex/fresh", "codex-fresh-token", fresh_upstream.url()),
    ]);
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let body = json!({"model":"gpt-5.4","input":"hi","stream":true});
    state.set_pinned(Some("codex/hot".into()));
    let seed = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "hold-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), 200);
    state.set_pinned(None);
    state.update_rate_limits("codex/hot", near_cap_7d(0.5));
    let next = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "hold-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(next.status(), 200);
    assert_eq!(hot_caps.len(), 2, "a mid-utilization binding never drains");
    assert_eq!(fresh_caps.len(), 0);
}

/// DEF-572 step 4 (F): with no eligible cooler sibling the drain GATE never
/// arms — the bound account serves and nothing mints. (The one-shot restore
/// branch itself is proven by
/// `char_codex_drain_restore_serves_bound_when_sibling_unselectable` below.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_near_cap_without_sibling_serves_on_the_binding() {
    let hot_caps = Captures::default();
    let hot_upstream = TestServer::start(fast_codex_upstream(hot_caps.clone())).await;
    let cfg = codex_saturation_cfg(vec![codex_sub_account(
        "codex/hot",
        "codex-hot-token",
        hot_upstream.url(),
    )]);
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let body = json!({"model":"gpt-5.4","input":"hi","stream":true});
    let seed = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "solo-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), 200);
    state.update_rate_limits("codex/hot", near_cap_7d(0.95));
    let next = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "solo-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        next.status(),
        200,
        "no sibling => the drain cancels and the binding serves"
    );
    assert_eq!(hot_caps.len(), 2);
}

/// DEF-572 review fix: the ONE-SHOT RESTORE branch itself. The sibling
/// passes the drain gate (which deliberately omits burst-RPM pacing) but is
/// unselectable in `pick_account` because its burst window is saturated, so
/// selection comes up empty while the drain is armed — the restore must
/// cancel the drain and serve on the BOUND account, never mint or downgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_drain_restore_serves_bound_when_sibling_unselectable() {
    let hot_caps = Captures::default();
    let fresh_caps = Captures::default();
    let hot_upstream = TestServer::start(fast_codex_upstream(hot_caps.clone())).await;
    let fresh_upstream = TestServer::start(fast_codex_upstream(fresh_caps.clone())).await;
    let mut cfg = codex_saturation_cfg(vec![
        codex_sub_account("codex/hot", "codex-hot-token", hot_upstream.url()),
        codex_sub_account("codex/fresh", "codex-fresh-token", fresh_upstream.url()),
    ]);
    // A burst-RPM ceiling the sibling will sit exactly at.
    cfg.server.burst_rpm_limit = 2;
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let body = json!({"model":"gpt-5.4","input":"hi","stream":true});

    state.set_pinned(Some("codex/hot".into()));
    let seed = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "restore-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), 200);
    state.set_pinned(None);

    // Arm the drain (hot near cap) while saturating the sibling's burst
    // window so `is_candidate` refuses it inside pick_account. The sibling
    // needs a rate-limit record too: burst windows alone do not materialize
    // an account into the routing snapshot, and a snapshot-absent account
    // falls back to the always-candidate default.
    state.update_rate_limits("codex/hot", near_cap_7d(0.95));
    state.update_rate_limits("codex/fresh", near_cap_7d(0.05));
    state.record_request_burst("codex/fresh");
    state.record_request_burst("codex/fresh");

    let request = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "restore-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        request.status(),
        200,
        "the one-shot restore serves the bound account instead of minting"
    );
    assert_eq!(
        hot_caps.len(),
        2,
        "served by the BOUND account via the restore"
    );
    assert_eq!(
        fresh_caps.len(),
        0,
        "the unselectable sibling was never forwarded to"
    );
}

/// Upstream that forwards 200 headers immediately, then trickles `chunks` SSE
/// events `gap_ms` apart — a stream whose TOTAL duration outruns the parking
/// budget while every inter-chunk gap stays under the idle timeout.
fn slow_stream_codex_upstream(chunks: usize, gap_ms: u64) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |_req: Request| async move {
            let body = Body::from_stream(async_stream::stream! {
                for i in 0..chunks {
                    if i > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(gap_ms)).await;
                    }
                    yield Ok::<_, std::io::Error>(Bytes::from(format!(
                        "event: response.output_item.done\ndata: {{\"i\":{i}}}\n\n"
                    )));
                }
                yield Ok::<_, std::io::Error>(Bytes::from_static(
                    b"event: response.completed\ndata: {}\n\n",
                ));
            });
            Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(body)
                .unwrap()
        }),
    )
}

/// F3 (discipline: streams are never capped). Once upstream headers are
/// forwarded, NO parking deadline may terminate the request: `queue_wait_ms` /
/// `codex_wait_deadline_ms` are evaluated only in the PRE-forward wait/retry
/// loop. A stream that keeps delivering long past the parking budget must reach
/// the client whole — proving the N2 deadline gate is pre-forward parking only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn char_codex_stream_not_capped_after_headers() {
    // 5 chunks, 150ms apart => ~600ms of streaming AFTER headers, well past the
    // 300ms parking budget below.
    let upstream = TestServer::start(slow_stream_codex_upstream(5, 150)).await;
    let mut cfg = codex_saturation_cfg(vec![codex_sub_account(
        "codex/sub",
        "codex-token",
        upstream.url(),
    )]);
    // A tiny parking budget: if any deadline (wrongly) wrapped the forwarded
    // stream, the response would be cut long before it completes.
    cfg.pools.codex.traffic_control.queue_wait_ms = 300;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let started = now_ms();
    let resp = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "an admitted request streams a 200");
    let body = resp.bytes().await.unwrap();
    let elapsed = now_ms() - started;
    let text = String::from_utf8_lossy(&body);

    // Every chunk plus the terminal event survived, though the stream ran far
    // past the parking budget — the deadline never capped the forwarded stream.
    for i in 0..5 {
        assert!(
            text.contains(&format!("\"i\":{i}")),
            "chunk {i} missing — the forwarded stream was capped by a deadline: {text:?}"
        );
    }
    assert!(
        text.contains("response.completed"),
        "terminal event missing — the stream was cut before completing: {text:?}"
    );
    assert!(
        elapsed >= 300,
        "the stream genuinely outran the parking budget (took {elapsed}ms)"
    );
}
