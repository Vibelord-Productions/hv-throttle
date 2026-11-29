//! Throttle 0.6.58 WP-2 (BEY-7180): the Claude gateway, caller-quota and
//! stateful-compatibility contract, end to end through the real proxy app.
//!
//! Each test drives a real axum upstream on a TcpListener behind the real
//! throttle app over TCP (the `serve_loop_characterization.rs` harness shape,
//! copied because every tests/ file is its own crate) and asserts observable
//! outcomes only: client status, headers and bytes, the captured upstream
//! requests, and `/status` account facts.
//!
//! * Step 1: seat choice never moves the caller's meter; Fleet keeps the
//!   physical-account facts.
//! * Step 2: pool exhaustion, entitlement failure and invalid local
//!   authentication stay distinct, and none is `billing_error`.
//! * Steps 3/4: `?beta=true` and unknown protocol fields pass; gateway hint
//!   headers and the local bearer stay local; `metadata.user_id` is not
//!   authorization.
//! * Step 5: a `fallback_credit_token` reaches only its issuing account, and a
//!   credit refusal never changes account health.
//! * Step 6: the auto-mode exchange (beta, `safeguards`, `safeguard_results`)
//!   survives the subscription and paid routes, with a witness that fails
//!   when a safeguards field is stripped.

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
use serde_json::{json, Value};
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, ApiOverflowConfig, Config, PoolsConfig, RoutingStrategy, ServerConfig,
    TrafficControlConfig,
};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::proxy::create_app_with_state_and_tokens;
use throttle::state::StateStore;
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The `/status` `local_429_reasons` counters are process-global per pool
/// name, and every proxy here is a `claude` pool. Every test whose upstream
/// answers 429 holds this lock, so a test that asserts no new local 429 was
/// minted never sees a sibling test's mint.
static LOCAL_429_COUNTERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
struct Captured {
    headers: axum::http::HeaderMap,
    body: Bytes,
    uri: String,
}

impl Captured {
    fn auth(&self) -> &str {
        self.headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

#[derive(Clone, Default)]
struct Captures {
    inner: Arc<Mutex<Vec<Captured>>>,
}

impl Captures {
    fn all(&self) -> Vec<Captured> {
        self.inner.lock().unwrap().clone()
    }

    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

/// Reply chosen from (bearer, request body, global call index).
type Responder = Arc<dyn Fn(&str, &Value, usize) -> Response + Send + Sync>;

fn upstream_app(caps: Captures, responder: Responder) -> Router {
    let calls = Arc::new(AtomicUsize::new(0));
    let handler = move |request: Request| {
        let caps = caps.clone();
        let calls = calls.clone();
        let responder = responder.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let captured = Captured {
                headers: parts.headers.clone(),
                body: body.clone(),
                uri: parts.uri.to_string(),
            };
            let auth = captured.auth().to_owned();
            let value = captured.json();
            caps.inner.lock().unwrap().push(captured);
            let index = calls.fetch_add(1, Ordering::SeqCst);
            responder(&auth, &value, index)
        }
    };
    Router::new()
        .route("/v1/messages", post(handler.clone()))
        .route("/v1/messages/count_tokens", post(handler))
}

const TOKEN_A: &str = "gateway-contract-token-A";
const TOKEN_B: &str = "gateway-contract-token-B";
const PAID_KEY: &str = "gateway-contract-paid-key";
const MODEL: &str = "claude-fable-5";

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
            refresh_token: "gateway-contract-refresh".into(),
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

fn apikey_account(name: &str, key: &str, upstream_url: String) -> AccountConfig {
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
        upstream_url: Some(upstream_url),
        model: None,
    }
}

/// Carousel ordering (deterministic acct-1 first) and a short parking budget
/// so exhaustion resolves in about a second. The per-account RPM bucket is
/// widened (default 20/min holds a 3-request burst) because these tests send
/// bursts to one account on purpose: a credit-bearing turn may only use its
/// issuer, so local pacing must not be what the assertions observe.
fn base_cfg(upstream_url: String, accounts: Vec<AccountConfig>) -> Config {
    let mut pools = PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 1_200;
    pools.claude.traffic_control.initial_rpm_per_account = 600;
    pools.claude.traffic_control.max_rpm_per_account = 600;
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

async fn start(cfg: Config) -> TestServer {
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    TestServer::start(app).await
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn message_json(extra: Value) -> Value {
    let mut message = json!({
        "id": "msg_gateway_contract",
        "type": "message",
        "role": "assistant",
        "model": MODEL,
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 1, "output_tokens": 1}
    });
    if let (Some(target), Some(extra)) = (message.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    message
}

fn json_response(status: u16, body: &Value) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn sse_response(delta: Value) -> Response {
    let message_delta = json!({
        "type": "message_delta",
        "delta": delta,
        "usage": {"output_tokens": 1}
    });
    let body = format!(
        "event: message_start\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: message_delta\ndata: {}\n\n\
         event: message_stop\ndata: {}\n\n",
        json!({"type":"message_start","message":{"model":MODEL,"usage":{"input_tokens":1}}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}),
        message_delta,
        json!({"type":"message_stop"}),
    );
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from(body))
        .unwrap()
}

fn request_body(content: &str, extra: Value) -> Value {
    let mut body = json!({
        "model": MODEL,
        "max_tokens": 16,
        "messages": [{"role": "user", "content": content}],
    });
    if let (Some(target), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    body
}

async fn post_json(
    client: &Client,
    proxy: &TestServer,
    path: &str,
    body: &Value,
) -> reqwest::Response {
    client
        .post(format!("{}{}", proxy.url(), path))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap()
}

async fn status_json(client: &Client, proxy: &TestServer) -> Value {
    client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Wait until `/status` records `count` requests: a stream's completion
/// (request log, admission release) can trail the client's EOF by a scanner
/// cycle, and a client re-sends a minted credit only after it processed the
/// minting turn.
async fn wait_for_logged_requests(client: &Client, proxy: &TestServer, count: usize) {
    for _ in 0..50 {
        let status = status_json(client, proxy).await;
        if status["recent_requests"]
            .as_array()
            .is_some_and(|requests| requests.len() >= count)
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{count} requests were never logged");
}

/// Refusal provenance and account state for a failure message.
async fn status_brief(client: &Client, proxy: &TestServer) -> String {
    let status = status_json(client, proxy).await;
    format!(
        "local_429_reasons={} pressure={} accounts={}",
        status["local_429_reasons"], status["pressure"], status["accounts"]
    )
}

fn account_named<'a>(status: &'a Value, name: &str) -> &'a Value {
    status["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|account| account["name"] == name)
        .unwrap()
}

/// The client-visible personal meter: every `anthropic-ratelimit-unified-*`
/// header, sorted.
fn caller_meter(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    let mut meter: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| name.as_str().starts_with("anthropic-ratelimit-unified"))
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    meter.sort();
    meter
}

fn assert_account_healthy(status: &Value, name: &str) {
    let account = account_named(status, name);
    assert_eq!(account["status"], "available", "{name}: {account}");
    assert!(
        account["model_cooldowns"]
            .as_object()
            .is_none_or(|cooldowns| cooldowns.is_empty()),
        "{name} must not be benched: {account}"
    );
    let until = account["cooldown_until_ms"].as_u64().unwrap_or(0);
    assert!(
        until <= now_secs() * 1_000,
        "{name} must not be cooling: {account}"
    );
}

// ---------------------------------------------------------------------------
// Step 1: seat choice never moves the caller meter
// ---------------------------------------------------------------------------

/// Acceptance falsifier (spec WP-2): rotate a native session between a
/// near-limit seat and a healthy seat with unchanged caller budget; its
/// personal meter must not change because of seat choice. Under the former
/// pool-view presenter the first response showed the near-cap seat's 0.96
/// (the only fresh reading) and the second the healthy seat's 0.10, so the
/// equality below failed; the account facts on `/status` are kept.
#[tokio::test]
async fn seat_choice_never_moves_the_caller_meter_and_fleet_keeps_account_facts() {
    let caps = Captures::default();
    let reset_7d = now_secs() + 3 * 24 * 3600;
    let responder: Responder = Arc::new(move |auth: &str, body: &Value, _: usize| {
        let near_cap = auth == format!("Bearer {TOKEN_A}");
        let (five, seven, status) = if near_cap {
            ("0.97", "0.96", "allowed_warning")
        } else {
            ("0.10", "0.10", "allowed")
        };
        let mut response = if body["stream"] == true {
            sse_response(json!({"stop_reason": "end_turn"}))
        } else {
            json_response(200, &message_json(json!({})))
        };
        let headers = response.headers_mut();
        for (name, value) in [
            (
                "anthropic-ratelimit-unified-5h-utilization",
                five.to_owned(),
            ),
            ("anthropic-ratelimit-unified-5h-status", status.to_owned()),
            (
                "anthropic-ratelimit-unified-7d-utilization",
                seven.to_owned(),
            ),
            ("anthropic-ratelimit-unified-7d-reset", reset_7d.to_string()),
            ("anthropic-ratelimit-unified-7d-status", status.to_owned()),
            (
                "anthropic-ratelimit-unified-overage-status",
                "rejected".to_owned(),
            ),
            (
                "anthropic-ratelimit-unified-representative-claim",
                "seven_day".to_owned(),
            ),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        response
    });
    let upstream = TestServer::start(upstream_app(caps.clone(), responder)).await;
    let proxy = start(base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    ))
    .await;
    let client = isolated_install_identity::managed_client();

    let first = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("turn one", json!({})),
    )
    .await;
    assert_eq!(first.status(), 200);
    let first_meter = caller_meter(first.headers());
    let _ = first.bytes().await;
    // The near-cap seat cooled itself; the long session's next turn moves.
    let second = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("turn two", json!({"stream": true})),
    )
    .await;
    assert_eq!(second.status(), 200);
    let second_meter = caller_meter(second.headers());
    let _ = second.bytes().await;

    let served: Vec<String> = caps.all().iter().map(|c| c.auth().to_owned()).collect();
    assert_eq!(
        served,
        [format!("Bearer {TOKEN_A}"), format!("Bearer {TOKEN_B}")],
        "the session must actually rotate between the two seats"
    );
    assert_eq!(
        first_meter, second_meter,
        "seat choice moved the caller meter"
    );
    assert!(
        first_meter.is_empty(),
        "no enforced caller budget exists, so no personal meter: {first_meter:?}"
    );

    // Fleet keeps the physical-account facts.
    let status = status_json(&client, &proxy).await;
    let near = account_named(&status, "acct-1")["utilization_7d"]
        .as_f64()
        .unwrap();
    let healthy = account_named(&status, "acct-2")["utilization_7d"]
        .as_f64()
        .unwrap();
    assert!((near - 0.96).abs() < 1e-9, "{near}");
    assert!((healthy - 0.10).abs() < 1e-9, "{healthy}");
}

// ---------------------------------------------------------------------------
// Step 2: distinct refusal envelopes
// ---------------------------------------------------------------------------

/// Invalid local authentication is the native terminal 401 and a body field
/// claiming an identity (`metadata.user_id`) is never authorization. The
/// gateway attachment's carrier (the managed token as `Authorization: Bearer`)
/// authenticates on the Claude listener; the operator remote key stays on
/// `x-api-key` only.
#[tokio::test]
async fn invalid_local_auth_is_a_terminal_401_and_metadata_user_id_is_not_authority() {
    const REMOTE_KEY: &str = "gateway-contract-remote-key";
    let install = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        install.path().join("config"),
        install.path().join("data"),
    );
    let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap();
    let managed = tokens.for_pool("claude").unwrap().to_owned();
    let caps = Captures::default();
    let responder: Responder =
        Arc::new(|_: &str, _: &Value, _: usize| json_response(200, &message_json(json!({}))));
    let upstream = TestServer::start(upstream_app(caps.clone(), responder)).await;
    let mut cfg = base_cfg(upstream.url(), vec![oauth_account("acct-1", TOKEN_A)]);
    cfg.server.remote_key = Some(REMOTE_KEY.into());
    let (app, _, _) =
        create_app_with_state_and_tokens(cfg, StateStore::new_empty(), None, &tokens).unwrap();
    let proxy = TestServer::start(app).await;
    let client = Client::new();
    let send = |carrier: Option<(&'static str, String)>| {
        let mut request = client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .json(&request_body(
                "hi",
                json!({"metadata": {"user_id": REMOTE_KEY}}),
            ));
        if let Some((name, value)) = carrier {
            request = request.header(name, value);
        }
        request.send()
    };

    for carrier in [
        None,
        Some(("authorization", format!("Bearer {REMOTE_KEY}"))),
        Some((
            "authorization",
            "Bearer throttle_not_this_install".to_owned(),
        )),
    ] {
        let refused = send(carrier.clone()).await.unwrap();
        assert_eq!(refused.status(), 401, "{carrier:?}");
        assert_eq!(
            refused
                .headers()
                .get("x-should-retry")
                .and_then(|v| v.to_str().ok()),
            Some("false")
        );
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"]["type"], "authentication_error");
    }
    assert_eq!(caps.len(), 0, "a refused request never reaches upstream");

    for carrier in [
        ("authorization", format!("Bearer {managed}")),
        ("x-api-key", managed.clone()),
        ("x-api-key", REMOTE_KEY.to_owned()),
    ] {
        let accepted = send(Some(carrier.clone())).await.unwrap();
        assert_eq!(accepted.status(), 200, "{}", carrier.0);
        let _ = accepted.bytes().await;
    }
    for captured in caps.all() {
        assert_eq!(captured.auth(), format!("Bearer {TOKEN_A}"));
        assert!(captured.headers.get("x-api-key").is_none());
        assert_eq!(
            captured.json()["metadata"]["user_id"],
            REMOTE_KEY,
            "metadata passes through untouched as data"
        );
    }
}

/// Temporary eligible-pool exhaustion is a retryable 429 with a local wait,
/// even when the seat's own 429 said `billing_error` (that seat's refusal is
/// not the caller's spend cap); an entitlement block is a terminal 403.
/// Neither is `billing_error`. Before the WP-2 diagnostic filter the seat's
/// `billing_error` type and message were presented on the exhaustion body.
#[tokio::test]
async fn pool_exhaustion_and_entitlement_never_present_as_billing_refusals() {
    let _counters = LOCAL_429_COUNTERS.lock().await;
    let caps = Captures::default();
    let responder: Responder = Arc::new(|_: &str, _: &Value, _: usize| {
        json_response(
            429,
            &json!({"type":"error","error":{"type":"billing_error","message":"seat credit balance is too low"}}),
        )
    });
    let upstream = TestServer::start(upstream_app(caps.clone(), responder)).await;
    let proxy = start(base_cfg(
        upstream.url(),
        vec![oauth_account("acct-1", TOKEN_A)],
    ))
    .await;
    let client = isolated_install_identity::managed_client();
    let exhausted = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("hi", json!({})),
    )
    .await;
    assert_eq!(exhausted.status(), 429);
    assert_eq!(
        exhausted
            .headers()
            .get("x-should-retry")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(exhausted.headers().get("retry-after").is_some());
    assert!(caller_meter(exhausted.headers()).is_empty());
    let body: Value = exhausted.json().await.unwrap();
    assert_eq!(body["error"]["type"], "rate_limit_error", "{body}");
    assert!(
        !body.to_string().contains("seat credit balance"),
        "a seat's billing message is not the caller's: {body}"
    );

    let caps = Captures::default();
    let responder: Responder = Arc::new(|_: &str, _: &Value, _: usize| {
        json_response(
            403,
            &json!({"type":"error","error":{"type":"permission_error","details":{"error_code":"oauth_not_allowed_for_organization"}}}),
        )
    });
    let upstream = TestServer::start(upstream_app(caps, responder)).await;
    let proxy = start(base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    ))
    .await;
    let blocked = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("hi", json!({})),
    )
    .await;
    assert_eq!(blocked.status(), 403);
    assert_eq!(
        blocked
            .headers()
            .get("x-should-retry")
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    let body: Value = blocked.json().await.unwrap();
    assert_eq!(body["error"]["type"], "permission_error");
    assert_eq!(body["error"]["code"], "pool_access_blocked");
}

// ---------------------------------------------------------------------------
// Steps 3 and 4: protocol extensions pass, hints and credentials stay local
// ---------------------------------------------------------------------------

#[tokio::test]
async fn beta_query_and_unknown_fields_pass_while_hints_and_local_bearer_stay_local() {
    let caps = Captures::default();
    let responder: Responder =
        Arc::new(|_: &str, _: &Value, _: usize| json_response(200, &message_json(json!({}))));
    let upstream = TestServer::start(upstream_app(caps.clone(), responder)).await;
    let proxy = start(base_cfg(
        upstream.url(),
        vec![oauth_account("acct-1", TOKEN_A)],
    ))
    .await;
    let client = Client::new();
    // VIBE-3916: the pool port serves only its managed client token, so the
    // local bearer is the one the gateway attachment presents; it must still
    // never reach upstream.
    let local_bearer = isolated_install_identity::managed_local_client_token("claude");
    let body = request_body(
        "hi",
        json!({
            "output_config": {"effort": "high"},
            "context_management": {"edits": []},
            "thread": {"id": "thread-fixture"},
            "diagnostics": {"previous_message_id": "msg_prev"},
            "future_field_2099": {"nested": [1, 2, 3]},
            "metadata": {"user_id": "{\"session_id\":\"fixture\"}"}
        }),
    );
    let raw = serde_json::to_vec(&body).unwrap();
    for path in [
        "/v1/messages?beta=true",
        "/v1/messages/count_tokens?beta=true",
    ] {
        let response = client
            .post(format!("{}{}", proxy.url(), path))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .header("authorization", format!("Bearer {local_bearer}"))
            .header("x-claude-code-request-class", "main")
            .header("x-claude-code-agent-type", "main")
            .header("x-claude-code-prompt-id", "prompt-fixture")
            .header("x-claude-code-context-compacted", "false")
            .header("x-claude-code-session-id", "session-fixture")
            .body(raw.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{path}");
        let _ = response.bytes().await;
    }
    let captured = caps.all();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0].uri, "/v1/messages?beta=true");
    assert_eq!(captured[1].uri, "/v1/messages/count_tokens?beta=true");
    for request in &captured {
        assert_eq!(
            request.body.as_ref(),
            raw.as_slice(),
            "unknown fields pass byte-for-byte"
        );
        assert!(request
            .headers
            .keys()
            .all(|name| !name.as_str().starts_with("x-claude-code-")));
        for (name, value) in &request.headers {
            assert!(
                !value.to_str().unwrap_or_default().contains(&local_bearer),
                "{name} carries the local bearer upstream"
            );
        }
        assert_eq!(request.auth(), format!("Bearer {TOKEN_A}"));
    }
}

// ---------------------------------------------------------------------------
// Step 5: fallback credits reach only their issuer
// ---------------------------------------------------------------------------

/// Acceptance falsifier (spec WP-2): credits across two organizations,
/// unknown provenance and an issuer refusal. A credit minted by acct-1 on a
/// stream is presented only to acct-1 even though carousel rotation sends
/// credit-less turns to acct-2; an unknown credit is refused locally with the
/// native credit class and never dispatched; the issuer's own credit refusal
/// (`has expired`) reaches the client unchanged and leaves every account
/// healthy; when the issuer cools mid-request the request is answered at once
/// with the native credit outcome (never parked on the other organization's
/// capacity, never a pool-exhaustion 429), and a later credit is refused
/// locally rather than replayed to the other organization.
#[tokio::test]
async fn fallback_credit_reaches_only_its_issuer_and_credit_refusals_never_touch_health() {
    let _counters = LOCAL_429_COUNTERS.lock().await;
    let minted = format!("fct-{}", uuid::Uuid::new_v4());
    let caps = Captures::default();
    let mint_for_responder = minted.clone();
    let responder: Responder = Arc::new(move |auth: &str, body: &Value, _: usize| {
        let content = body["messages"][0]["content"].as_str().unwrap_or_default();
        let issuer = auth == format!("Bearer {TOKEN_A}");
        if content == "mint" {
            return sse_response(json!({
                "stop_reason": "refusal",
                "stop_details": {"type": "refusal", "fallback_credit_token": mint_for_responder}
            }));
        }
        if let Some(credit) = body["fallback_credit_token"].as_str() {
            if credit != mint_for_responder || !issuer {
                return json_response(
                    400,
                    &json!({"type":"error","error":{"type":"invalid_request_error","message":"fallback_credit_token: does not belong to this organization"}}),
                );
            }
            if content == "expire" {
                return json_response(
                    400,
                    &json!({"type":"error","error":{"type":"invalid_request_error","message":"fallback_credit_token: has expired"}}),
                );
            }
            if content == "cool" {
                // The issuer's window is exhausted for 15 minutes.
                let mut response = json_response(
                    429,
                    &json!({"type":"error","error":{"type":"rate_limit_error","message":"exhausted"}}),
                );
                let headers = response.headers_mut();
                headers.insert(
                    "anthropic-ratelimit-unified-5h-utilization",
                    "1.0".parse().unwrap(),
                );
                headers.insert(
                    "anthropic-ratelimit-unified-5h-reset",
                    (now_secs() + 900).to_string().parse().unwrap(),
                );
                headers.insert(
                    "anthropic-ratelimit-unified-5h-status",
                    "exhausted".parse().unwrap(),
                );
                return response;
            }
        }
        json_response(200, &message_json(json!({})))
    });
    let upstream = TestServer::start(upstream_app(caps.clone(), responder)).await;
    let mut cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            oauth_account("acct-2", TOKEN_B),
        ],
    );
    // The production park budget (90 s), not the harness's short one: a
    // cooled issuer must be answered at once, and a request parked on
    // acct-2's capacity (which it may not use) would hold it this long.
    let park_budget_ms = TrafficControlConfig::default().queue_wait_ms;
    cfg.pools.claude.traffic_control.queue_wait_ms = park_budget_ms;
    let proxy = start(cfg).await;
    let client = isolated_install_identity::managed_client();
    let issuer_auth = format!("Bearer {TOKEN_A}");
    let other_auth = format!("Bearer {TOKEN_B}");

    // Mint on acct-1 (carousel first) over a stream; the client receives
    // the credit unchanged.
    let mint = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("mint", json!({"stream": true})),
    )
    .await;
    assert_eq!(mint.status(), 200);
    let bytes = mint.bytes().await.unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains(&minted));
    assert_eq!(caps.all()[0].auth(), issuer_auth);
    wait_for_logged_requests(&client, &proxy, 1).await;

    // Credit-bearing turns stay on the issuer; credit-less turns rotate.
    let mut credit_auths = Vec::new();
    let mut plain_auths = Vec::new();
    for turn in 0..3 {
        let before = caps.len();
        let response = post_json(
            &client,
            &proxy,
            "/v1/messages",
            &request_body(
                &format!("credit turn {turn}"),
                json!({"fallback_credit_token": minted}),
            ),
        )
        .await;
        let code = response.status();
        if code != 200 {
            let text = response.text().await.unwrap_or_default();
            let brief = status_brief(&client, &proxy).await;
            panic!("credit turn {turn}: {code} {text}; {brief}");
        }
        let _ = response.bytes().await;
        credit_auths.extend(caps.all()[before..].iter().map(|c| c.auth().to_owned()));
        // Two consecutive credit-less turns: carousel rotation over both
        // accounts reaches acct-2 on one of them.
        for half in ["a", "b"] {
            let before = caps.len();
            let response = post_json(
                &client,
                &proxy,
                "/v1/messages",
                &request_body(&format!("plain turn {turn}{half}"), json!({})),
            )
            .await;
            assert_eq!(response.status(), 200);
            let _ = response.bytes().await;
            plain_auths.extend(caps.all()[before..].iter().map(|c| c.auth().to_owned()));
        }
    }
    assert_eq!(credit_auths.len(), 3);
    assert!(
        credit_auths.iter().all(|auth| *auth == issuer_auth),
        "credit-bearing turns stay on the issuer: {credit_auths:?}"
    );
    assert!(
        plain_auths.contains(&other_auth),
        "positive control: credit-less turns do rotate to acct-2: {plain_auths:?}"
    );

    // Unknown provenance: the native credit class, no dispatch.
    let before = caps.len();
    let unknown = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body(
            "unknown",
            json!({"fallback_credit_token": "fct-never-minted"}),
        ),
    )
    .await;
    assert_eq!(unknown.status(), 400);
    let body: Value = unknown.json().await.unwrap();
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .starts_with("fallback_credit_token: "));
    assert_eq!(caps.len(), before, "an unknown credit is never dispatched");

    // The issuer's own credit refusal is native and is not account health.
    let expired = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("expire", json!({"fallback_credit_token": minted})),
    )
    .await;
    assert_eq!(expired.status(), 400);
    let body: Value = expired.json().await.unwrap();
    assert_eq!(
        body["error"]["message"],
        "fallback_credit_token: has expired"
    );
    let status = status_json(&client, &proxy).await;
    assert_account_healthy(&status, "acct-1");
    assert_account_healthy(&status, "acct-2");

    // The issuer cools mid-request: the request does not cross
    // organizations and does not park on acct-2's idle capacity until its
    // budget is spent. It is answered at once with the client's native
    // credit outcome, which Claude Code meets by stripping the credit, and
    // mints no pool-exhaustion 429 while the pool is healthy. Before the
    // fix this turn parked the whole budget and then returned a local 429
    // counted under `local_429_reasons`.
    let reasons_before = status_json(&client, &proxy).await["local_429_reasons"].clone();
    assert!(reasons_before.is_object(), "{reasons_before}");
    let before = caps.len();
    let started = std::time::Instant::now();
    let cooled = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("cool", json!({"fallback_credit_token": minted})),
    )
    .await;
    let elapsed = started.elapsed();
    let code = cooled.status();
    let body: Value = cooled.json().await.unwrap_or(Value::Null);
    assert_eq!(
        code, 400,
        "the cooled issuer's native credit outcome: {body}"
    );
    assert_eq!(body["error"]["type"], "invalid_request_error", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.starts_with("fallback_credit_token: ")),
        "{body}"
    );
    // One upstream round trip on loopback; the bound is a ninth of the park
    // budget, so a request that parks the budget out cannot pass it.
    let bound = std::time::Duration::from_millis(park_budget_ms / 9);
    assert!(
        elapsed < bound,
        "the cooled credit turn waited {elapsed:?} (bound {bound:?})"
    );
    let auths: Vec<String> = caps.all()[before..]
        .iter()
        .map(|c| c.auth().to_owned())
        .collect();
    assert_eq!(
        auths,
        vec![issuer_auth.clone()],
        "only the issuer is tried for the cooled turn"
    );
    let status = status_json(&client, &proxy).await;
    assert_eq!(
        status["local_429_reasons"], reasons_before,
        "a credit refusal is not a pool-exhaustion 429"
    );
    assert_account_healthy(&status, "acct-2");
    let before = caps.len();
    let unavailable = post_json(
        &client,
        &proxy,
        "/v1/messages",
        &request_body("after cooling", json!({"fallback_credit_token": minted})),
    )
    .await;
    assert_eq!(unavailable.status(), 400);
    let body: Value = unavailable.json().await.unwrap();
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .starts_with("fallback_credit_token: "));
    assert_eq!(caps.len(), before);

    for request in caps.all() {
        if request.json()["fallback_credit_token"].is_string() {
            assert_eq!(
                request.auth(),
                issuer_auth,
                "a credit crossed organizations: {}",
                request.uri
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Step 6: the auto-mode exchange survives subscription and paid routes
// ---------------------------------------------------------------------------

/// Synthetic auto-mode exchange fixture. The beta value and field contents
/// are fixture data shaped like the client exchange (spec §8.2 safeguards
/// anchors), not a recorded provider payload.
const AUTO_MODE_BETA: &str = "auto-mode-fixture-2099-01-01";

fn safeguards_request() -> Value {
    json!({
        "classifier": {"mode": "auto", "policy": "fixture"},
        "checks": [{"name": "bash", "action": "review"}, {"name": "write", "action": "allow"}]
    })
}

fn safeguard_results() -> Value {
    json!([{"check": "bash", "verdict": "allowed", "reason": "fixture"}])
}

/// The auto-mode witness: the upstream saw the beta and the exact
/// `safeguards` object, and the client saw the exact `safeguard_results`.
fn auto_mode_exchange_intact(
    upstream_beta: &str,
    upstream_body: &Value,
    client_results: &Value,
) -> Result<(), String> {
    if !upstream_beta
        .split(',')
        .any(|beta| beta.trim() == AUTO_MODE_BETA)
    {
        return Err(format!("auto-mode beta missing upstream: {upstream_beta}"));
    }
    if upstream_body.get("safeguards") != Some(&safeguards_request()) {
        return Err(format!(
            "safeguards changed upstream: {:?}",
            upstream_body.get("safeguards")
        ));
    }
    if client_results != &safeguard_results() {
        return Err(format!("safeguard_results changed: {client_results}"));
    }
    Ok(())
}

/// Prove the detector: a test proxy that strips a safeguards field (or the
/// results) makes the witness fail.
#[test]
fn auto_mode_witness_fails_when_a_safeguards_field_is_stripped() {
    let intact = request_body("auto", json!({"safeguards": safeguards_request()}));
    assert!(auto_mode_exchange_intact(AUTO_MODE_BETA, &intact, &safeguard_results()).is_ok());

    let mut stripped_field = intact.clone();
    stripped_field["safeguards"]
        .as_object_mut()
        .unwrap()
        .remove("checks");
    assert!(
        auto_mode_exchange_intact(AUTO_MODE_BETA, &stripped_field, &safeguard_results()).is_err()
    );
    let mut stripped_object = intact.clone();
    stripped_object
        .as_object_mut()
        .unwrap()
        .remove("safeguards");
    assert!(
        auto_mode_exchange_intact(AUTO_MODE_BETA, &stripped_object, &safeguard_results()).is_err()
    );
    assert!(auto_mode_exchange_intact(AUTO_MODE_BETA, &intact, &json!(null)).is_err());
    assert!(auto_mode_exchange_intact("other-beta", &intact, &safeguard_results()).is_err());
}

fn auto_mode_responder() -> Responder {
    Arc::new(|auth: &str, body: &Value, _: usize| {
        if auth == format!("Bearer {TOKEN_A}") && body["messages"][0]["content"] == "paid" {
            // The subscription seat is exhausted, so the paid lane serves.
            let mut response = json_response(
                429,
                &json!({"type":"error","error":{"type":"rate_limit_error","message":"exhausted"}}),
            );
            let headers = response.headers_mut();
            headers.insert(
                "anthropic-ratelimit-unified-5h-utilization",
                "1.0".parse().unwrap(),
            );
            headers.insert(
                "anthropic-ratelimit-unified-5h-reset",
                (now_secs() + 900).to_string().parse().unwrap(),
            );
            headers.insert(
                "anthropic-ratelimit-unified-5h-status",
                "exhausted".parse().unwrap(),
            );
            return response;
        }
        if body["stream"] == true {
            return sse_response(json!({
                "stop_reason": "end_turn",
                "safeguard_results": safeguard_results()
            }));
        }
        json_response(
            200,
            &message_json(json!({"safeguard_results": safeguard_results()})),
        )
    })
}

/// Acceptance (spec WP-2 step 6): the complete auto-mode exchange passes
/// unchanged on the subscription route (buffered and streamed) and on the
/// paid route, whose max-token clamp re-serializes the body.
#[tokio::test]
async fn auto_mode_exchange_survives_subscription_and_paid_routes() {
    let _counters = LOCAL_429_COUNTERS.lock().await;
    let caps = Captures::default();
    let upstream = TestServer::start(upstream_app(caps.clone(), auto_mode_responder())).await;
    let mut cfg = base_cfg(
        upstream.url(),
        vec![
            oauth_account("acct-1", TOKEN_A),
            apikey_account("api-overflow", PAID_KEY, upstream.url()),
        ],
    );
    cfg.api_overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let proxy = start(cfg).await;
    let client = isolated_install_identity::managed_client();

    for (content, stream, expected_auth) in [
        ("subscription", false, format!("Bearer {TOKEN_A}")),
        ("subscription stream", true, format!("Bearer {TOKEN_A}")),
        ("paid", false, format!("Bearer {PAID_KEY}")),
    ] {
        let before = caps.len();
        let body = request_body(
            content,
            json!({"stream": stream, "safeguards": safeguards_request()}),
        );
        let response = client
            .post(format!("{}/v1/messages?beta=true", proxy.url()))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", AUTO_MODE_BETA)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{content}");
        let bytes = response.bytes().await.unwrap();
        let client_results = if stream {
            String::from_utf8_lossy(&bytes)
                .lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .filter_map(|data| serde_json::from_str::<Value>(data).ok())
                .find(|event| event["type"] == "message_delta")
                .map(|event| event["delta"]["safeguard_results"].clone())
                .unwrap_or(Value::Null)
        } else {
            serde_json::from_slice::<Value>(&bytes).unwrap()["safeguard_results"].clone()
        };
        let served = caps.all()[before..]
            .iter()
            .rfind(|request| request.auth() == expected_auth)
            .cloned()
            .unwrap_or_else(|| panic!("{content}: {expected_auth} never served"));
        let beta = served
            .headers
            .get("anthropic-beta")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        auto_mode_exchange_intact(&beta, &served.json(), &client_results)
            .unwrap_or_else(|failure| panic!("{content}: {failure}"));
        assert_eq!(served.uri, "/v1/messages?beta=true", "{content}");
    }
}
