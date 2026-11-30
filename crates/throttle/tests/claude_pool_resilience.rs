//! Claude pool resilience through the real Anthropic serve loop (BEY-7179,
//! Throttle 0.6.58 WP-1 steps 1, 3, 4 and 6).
//!
//! Synthetic loopback fixtures behind the real throttle app, exercised over
//! TCP like `characterization_codex.rs`. They are not provider probes and
//! prove nothing about a live provider's fault rate. Each test names the
//! pre-repair behaviour that turns it red.
//!
//! * A transport failure before response headers, or an upstream
//!   500/502/503/504, rotates once through a healthy sibling under the
//!   existing attempt budget — but only for a replay-safe request: hosted or
//!   unknown tool forms are never dispatched twice.
//! * The metered overflow lane is dispatched at most once per request, even
//!   after a wait clears the request's tried set.
//! * `[server].request_timeout_secs` bounds header and non-streaming waits
//!   as ONE budget per request that rotation shares, never a fresh allowance
//!   per attempt; the stream inactivity timeout bounds stream silence only;
//!   an event stream is never capped by total duration.
//! * A cut after content began is never re-dispatched and benches only the
//!   attempt's model family, briefly.
//! * A client that disconnects stops every future dispatch.
//! * Steps 2 and 5 (BEY-7044): an event stream that fails before any content
//!   (an `overloaded_error`/`api_error` event, or a cut after only metadata)
//!   is replayed on a sibling within bounds, at most twice per request inside
//!   the attempt ceiling, and never after content or for hosted/unknown
//!   tools; a held prefix never outlasts the request's remaining timeout
//!   budget; every dispatched paid attempt keeps its full hold across a
//!   replacement, a missing terminal and a restart.
//!
//! Timeout tests are SCALED: the 600 s request timeout and 120 s idle timeout
//! of production become a few seconds here, preserving their ordering.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use reqwest::Client;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
use throttle::state::StateStore;

const MODEL: &str = "claude-sonnet-4-6";
const FAMILY: &str = "sonnet";
const TOKEN_A: &str = "resilience-token-a";
const TOKEN_B: &str = "resilience-token-b";
/// The serve loop's short upstream-fault family bench (`UPSTREAM_FAULT_COOLDOWN_MS`).
const FAULT_BENCH_MS: u64 = 5_000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    stopped.await.ok();
                })
                .await
                .ok();
        });
        Self {
            addr,
            _shutdown: shutdown,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// Every upstream request: its bearer and its parsed body.
#[derive(Clone, Default)]
struct Calls(Arc<Mutex<Vec<(String, Value)>>>);

impl Calls {
    fn push(&self, bearer: String, body: &[u8]) -> usize {
        let mut calls = self.0.lock().unwrap();
        calls.push((bearer, serde_json::from_slice(body).unwrap_or(Value::Null)));
        calls.len() - 1
    }
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn bearers(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().map(|c| c.0.clone()).collect()
    }
    fn models(&self) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.1["model"].clone())
            .collect()
    }
}

type Responder = Arc<dyn Fn(usize) -> Response + Send + Sync>;

/// An axum upstream answering `/v1/messages` by global call index.
fn upstream(calls: Calls, delay: Option<(usize, Duration)>, responder: Responder) -> Router {
    Router::new().route(
        "/v1/messages",
        post(move |req: Request| {
            let calls = calls.clone();
            let responder = responder.clone();
            async move {
                let (parts, body) = req.into_parts();
                let bearer = parts
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let index = calls.push(bearer, &body);
                if let Some((from, delay)) = delay {
                    if index >= from {
                        tokio::time::sleep(delay).await;
                    }
                }
                responder(index)
            }
        }),
    )
}

fn message_json() -> String {
    json!({
        "id": "msg_resilience",
        "type": "message",
        "role": "assistant",
        "model": MODEL,
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 3, "output_tokens": 1}
    })
    .to_string()
}

fn ok_json() -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(message_json()))
        .unwrap()
}

const SERVER_ERROR_BODY: &str =
    r#"{"type":"error","error":{"type":"api_error","message":"synthetic internal error"}}"#;

fn server_error(status: u16) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("request-id", "req_synthetic_5xx")
        .body(Body::from(SERVER_ERROR_BODY))
        .unwrap()
}

const SSE_START: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_cut\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n";
const SSE_END: &str = "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

fn sse(body: Body) -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .header("request-id", "req_synthetic_stream")
        .body(body)
        .unwrap()
}

/// A raw HTTP/1.1 upstream for the fault axum cannot express: it reads one
/// complete request per connection, records it, then resets the connection
/// (SO_LINGER 0: an RST, before any response byte) while `index < resets`,
/// and answers the message JSON afterwards.
async fn raw_reset_upstream(calls: Calls, resets: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let calls = calls.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 8192];
                let (head_end, content_length) = loop {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (end + 4, length);
                    }
                };
                while buffer.len() < head_end + content_length {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
                if !head.starts_with("POST /v1/messages") {
                    // Only the messages route is under test; anything else is
                    // neither counted nor reset.
                    let _ = socket
                        .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                    return;
                }
                let bearer = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("authorization")
                            .then(|| value.trim().to_owned())
                    })
                    .unwrap_or_default();
                let index = calls.push(bearer, &buffer[head_end..head_end + content_length]);
                if index < resets {
                    socket.set_zero_linger().unwrap();
                    drop(socket);
                    return;
                }
                let body = message_json();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn oauth_account(name: &str, token: &str) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "max".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: token.into(),
            refresh_token: "resilience-refresh".into(),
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

fn apikey_account(name: &str, key: &str) -> AccountConfig {
    AccountConfig {
        provider: Provider::AnthropicApi,
        plan_type: "api-overflow".into(),
        credential: Some(Credential::Apikey { key: key.into() }),
        ..oauth_account(name, key)
    }
}

/// Two OAuth subscription accounts, carousel order, request timeout 600 s and
/// stream idle timeout 120 s unless a test scales them.
fn config(upstream_url: String, accounts: Vec<AccountConfig>) -> Config {
    let mut pools = PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 3_000;
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Carousel,
            max_startup_wait_ms: 0,
            ..ServerConfig::default()
        },
        accounts,
        config_file: "/dev/null".into(),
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

fn pair(upstream_url: String) -> Config {
    config(
        upstream_url,
        vec![
            oauth_account("acct-a", TOKEN_A),
            oauth_account("acct-b", TOKEN_B),
        ],
    )
}

async fn start_proxy(cfg: Config, state: StateStore) -> TestServer {
    let (app, _, _) = create_app_with_state(cfg, state, None).unwrap();
    TestServer::start(app).await
}

fn request(extra: Value) -> Value {
    let mut body = json!({
        "model": MODEL,
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "resilience"}]
    });
    if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            body.insert(key.clone(), value.clone());
        }
    }
    body
}

async fn post_messages(client: &Client, proxy: &TestServer, body: &Value) -> reqwest::Response {
    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap()
}

/// The account a bearer belongs to.
fn account_of(bearer: &str) -> &'static str {
    match bearer.strip_prefix("Bearer ") {
        Some(TOKEN_A) => "acct-a",
        Some(TOKEN_B) => "acct-b",
        _ => panic!("unexpected bearer {bearer}"),
    }
}

/// `name`'s family bench is set, bounded by the short fault bench (plus
/// scheduling slack), and the account-wide bench is untouched.
fn assert_short_family_bench(state: &StateStore, name: &str, max_ms: u64) {
    let accounts = state.account_states();
    let account = accounts.get(name).expect("the faulted account has state");
    let until = *account
        .model_cooldown_until_ms
        .get(FAMILY)
        .unwrap_or_else(|| panic!("{name}: no {FAMILY} bench: {account:?}"));
    let now = now_ms();
    assert!(until > now, "{name}: the family bench already expired");
    assert!(
        until <= now + max_ms + 1_000,
        "{name}: bench {} ms exceeds the bounded fault bench",
        until - now
    );
    assert_eq!(
        account.cooldown_until_ms, 0,
        "{name}: an upstream fault never benches the whole account"
    );
    assert!(!account.auth_failed && !account.disabled);
}

fn assert_no_bench(state: &StateStore, name: &str) {
    let accounts = state.account_states();
    if let Some(account) = accounts.get(name) {
        assert!(
            account
                .model_cooldown_until_ms
                .get(FAMILY)
                .is_none_or(|until| *until <= now_ms()),
            "{name} was benched without a fault: {account:?}"
        );
        assert_eq!(account.cooldown_until_ms, 0);
    }
}

// ---------------------------------------------------------------------------
// Step 1: pre-header faults rotate through a healthy sibling
// ---------------------------------------------------------------------------

/// A reset before response headers on the first account, with a healthy
/// sibling: one completion of the REQUESTED model, exactly one upstream call
/// per account, and only a short family bench on the reset account.
/// Pre-repair: the serve loop returned a bare 502 after one call.
#[tokio::test]
async fn reset_before_headers_with_a_healthy_sibling_completes_on_the_requested_model() {
    let calls = Calls::default();
    let upstream = raw_reset_upstream(calls.clone(), 1).await;
    let state = StateStore::new_empty();
    let proxy = start_proxy(pair(upstream), state.clone()).await;

    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(json!({})),
    )
    .await;
    assert_eq!(response.status(), 200, "the sibling serves the request");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["content"][0]["text"], "ok");
    assert_eq!(body["model"], MODEL);

    assert_eq!(calls.len(), 2, "one reset, one completion");
    let bearers = calls.bearers();
    assert_ne!(
        bearers[0], bearers[1],
        "one upstream call per account, never the reset account twice"
    );
    assert!(
        calls.models().iter().all(|model| model == MODEL),
        "every attempt carries the requested model, never a fallback: {:?}",
        calls.models()
    );
    let reset = account_of(&bearers[0]);
    let served = account_of(&bearers[1]);
    assert_short_family_bench(&state, reset, FAULT_BENCH_MS);
    assert_no_bench(&state, served);
}

/// An upstream 503 then a healthy sibling: the client receives the sibling's
/// completion, never the 503. Pre-repair: the 503 was returned verbatim.
#[tokio::test]
async fn a_503_rotates_to_a_sibling_success_and_benches_only_the_family() {
    for status in [500, 502, 503, 504] {
        let calls = Calls::default();
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(move |index| {
                if index == 0 {
                    server_error(status)
                } else {
                    ok_json()
                }
            }),
        ))
        .await;
        let state = StateStore::new_empty();
        let proxy = start_proxy(pair(server.url()), state.clone()).await;

        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &request(json!({})),
        )
        .await;
        assert_eq!(response.status(), 200, "{status}: the sibling serves");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["content"][0]["text"], "ok", "{status}");
        assert_eq!(calls.len(), 2, "{status}");
        let bearers = calls.bearers();
        assert_ne!(bearers[0], bearers[1], "{status}");
        assert!(calls.models().iter().all(|model| model == MODEL));
        assert_short_family_bench(&state, account_of(&bearers[0]), FAULT_BENCH_MS);
        let n5xx: u64 = state
            .throughput_window("claude", 3600)
            .iter()
            .map(|bucket| bucket.n5xx)
            .sum();
        assert_eq!(n5xx, 1, "{status}: the 5xx stays visible per attempt");
    }
}

/// Hosted, computer-use, server-bash, unknown tool forms and MCP servers are
/// never dispatched twice: the provider's 503 is returned unchanged and a
/// reset before headers answers the typed `upstream_transport` 502 after one
/// call. Client-executed custom tools (the control) do rotate.
/// Sabotage: dropping the replay-safety gate re-sends each to the sibling.
#[tokio::test]
async fn a_request_with_server_executed_or_unknown_tools_is_never_dispatched_twice() {
    let unsafe_forms = [
        json!({"tools": [{"type": "web_search_20250305", "name": "web_search", "max_uses": 1}]}),
        json!({"tools": [{"type": "computer_20250124", "name": "computer", "display_width_px": 1024, "display_height_px": 768}]}),
        json!({"tools": [{"type": "bash_20250124", "name": "bash"}]}),
        json!({"tools": [{"type": "code_execution_20250825", "name": "code_execution"}]}),
        json!({"tools": [{"type": "a_future_tool_2027", "name": "future"}]}),
        json!({"tools": [{"name": "client_tool", "input_schema": {"type": "object"}}, "not-an-object"]}),
        json!({"mcp_servers": [{"type": "url", "url": "https://mcp.invalid/sse", "name": "remote"}]}),
    ];
    for form in &unsafe_forms {
        let calls = Calls::default();
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(|index| {
                if index == 0 {
                    server_error(503)
                } else {
                    ok_json()
                }
            }),
        ))
        .await;
        let proxy = start_proxy(pair(server.url()), StateStore::new_empty()).await;
        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &request(form.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            503,
            "{form}: the provider's 503 is returned"
        );
        assert_eq!(
            response.headers()["request-id"],
            "req_synthetic_5xx",
            "{form}: unchanged provider response"
        );
        assert_eq!(response.text().await.unwrap(), SERVER_ERROR_BODY, "{form}");
        assert_eq!(calls.len(), 1, "{form}: dispatched exactly once");

        let calls = Calls::default();
        let upstream = raw_reset_upstream(calls.clone(), usize::MAX).await;
        let proxy = start_proxy(pair(upstream), StateStore::new_empty()).await;
        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &request(form.clone()),
        )
        .await;
        assert_eq!(response.status(), 502, "{form}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["type"], "api_error", "{form}");
        assert_eq!(body["error"]["code"], "upstream_transport", "{form}");
        assert_eq!(
            calls.len(),
            1,
            "{form}: a reset is not a licence to re-send"
        );
    }

    // Control: a client-executed custom tool is replay-safe and rotates.
    let calls = Calls::default();
    let upstream = raw_reset_upstream(calls.clone(), 1).await;
    let proxy = start_proxy(pair(upstream), StateStore::new_empty()).await;
    let custom = json!({"tools": [
        {"name": "read_file", "description": "read", "input_schema": {"type": "object"}},
        {"type": "custom", "name": "write_file", "input_schema": {"type": "object"}}
    ]});
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(custom),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(calls.len(), 2, "custom tools rotate to the sibling");
}

/// The metered overflow lane is dispatched at most once per request even when
/// a wait clears the tried set: warm-start prefers the paid lane, it 503s,
/// the only subscription is briefly cooling, the request waits for it and is
/// served there. Sabotage: removing the paid-lane fault exclusion re-picks the
/// warm-start lane after the wait (two paid dispatches).
#[tokio::test]
async fn a_faulted_paid_lane_is_never_dispatched_again_within_the_request() {
    let calls = Calls::default();
    let server =
        TestServer::start(upstream(calls.clone(), None, Arc::new(move |_| ok_json()))).await;
    // The paid lane answers from its own upstream, always 503.
    let paid_calls = Calls::default();
    let paid_server = TestServer::start(upstream(
        paid_calls.clone(),
        None,
        Arc::new(|_| server_error(503)),
    ))
    .await;
    let mut paid = apikey_account("api-overflow", "sk-resilience-overflow");
    paid.upstream_url = Some(paid_server.url());
    let mut cfg = config(server.url(), vec![oauth_account("acct-a", TOKEN_A), paid]);
    cfg.api_overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 2,
        warmup_ms: 60_000,
        ..ApiOverflowConfig::default()
    };
    let state = StateStore::new_empty();
    state.set_cooldown("acct-a", 400);
    let proxy = start_proxy(cfg, state.clone()).await;

    let response = isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", "host/wt/resilience-session/agent")
        .json(&request(json!({})))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "the subscription serves after its bench"
    );
    let _ = response.bytes().await;
    assert_eq!(
        paid_calls.len(),
        1,
        "one client request reached the metered lane {} times",
        paid_calls.len()
    );
    assert_eq!(calls.len(), 1, "the subscription served once");
}

// ---------------------------------------------------------------------------
// Step 4: request timeout versus stream inactivity timeout (scaled)
// ---------------------------------------------------------------------------

/// Scaled from "a non-streaming response that takes 200 s completes while the
/// 120 s idle timeout is shorter": headers arrive after 2.5 s against a 1 s
/// idle timeout and a 5 s request timeout. Pre-repair the idle timeout bounded
/// the header wait and cut the response (502).
#[tokio::test]
async fn a_non_streaming_response_slower_than_the_idle_timeout_completes() {
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        Some((0, Duration::from_millis(2_500))),
        Arc::new(|_| ok_json()),
    ))
    .await;
    let mut cfg = pair(server.url());
    cfg.server.stream_idle_timeout_secs = Some(1);
    cfg.server.request_timeout_secs = 5;
    let proxy = start_proxy(cfg, StateStore::new_empty()).await;

    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(json!({})),
    )
    .await;
    assert_eq!(
        response.status(),
        200,
        "the slow non-streaming response completes"
    );
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["content"][0]["text"], "ok");
    assert_eq!(calls.len(), 1, "no timeout, so no rotation");
}

/// A response past the configured request timeout times out with the typed
/// `504 timeout_error`, after one call (the elapsed budget is spent, so no
/// rotation), well before the 3 s upstream delay. Pre-repair the request
/// timeout was never applied and the 30 s idle timeout let it complete.
#[tokio::test]
async fn a_response_past_the_configured_deadline_times_out() {
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        Some((0, Duration::from_secs(3))),
        Arc::new(|_| ok_json()),
    ))
    .await;
    let mut cfg = pair(server.url());
    cfg.server.stream_idle_timeout_secs = Some(30);
    cfg.server.request_timeout_secs = 1;
    let state = StateStore::new_empty();
    let proxy = start_proxy(cfg, state.clone()).await;

    let started = Instant::now();
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(json!({})),
    )
    .await;
    assert_eq!(response.status(), 504);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "timeout_error");
    assert!(
        started.elapsed() < Duration::from_millis(2_500),
        "the request timeout, not the upstream, ended the wait: {:?}",
        started.elapsed()
    );
    assert_eq!(calls.len(), 1, "a timed-out request is never re-dispatched");
}

/// Rotation shares the request's one `request_timeout_secs` budget (WP-1
/// step 6), scaled from "a replay-safe request whose first account 503s after
/// 0.6 T while the sibling would answer after another 0.6 T": the sibling is
/// dispatched with only the 0.4 T left, so the request answers the typed
/// `504 timeout_error` at about T after two upstream calls. Pre-repair every
/// attempt got a fresh full timeout and the sibling's 200 arrived at 1.2 T.
#[tokio::test]
async fn a_rotated_request_times_out_at_the_shared_request_deadline() {
    let request_timeout = Duration::from_secs(4);
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        Some((0, Duration::from_millis(2_400))),
        Arc::new(|index| {
            if index == 0 {
                server_error(503)
            } else {
                ok_json()
            }
        }),
    ))
    .await;
    let mut cfg = pair(server.url());
    cfg.server.stream_idle_timeout_secs = Some(30);
    cfg.server.request_timeout_secs = request_timeout.as_secs();
    let state = StateStore::new_empty();
    let proxy = start_proxy(cfg, state.clone()).await;

    let started = Instant::now();
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(json!({})),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(
        response.status(),
        504,
        "the sibling may not outlive the request's shared budget ({elapsed:?})"
    );
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "timeout_error");
    assert_eq!(calls.len(), 2, "the 503 rotated once to the sibling");
    let bearers = calls.bearers();
    assert_ne!(bearers[0], bearers[1], "one call per account");
    assert!(
        elapsed >= request_timeout - Duration::from_millis(200),
        "the sibling ran the remaining budget out: {elapsed:?}"
    );
    assert!(
        elapsed < request_timeout + Duration::from_millis(750),
        "the request ended at its configured timeout, not one per attempt: {elapsed:?}"
    );
    assert_short_family_bench(&state, account_of(&bearers[0]), FAULT_BENCH_MS);
}

/// A fault that leaves less of the shared budget than a re-dispatch needs
/// (the serve loop's 500 ms floor) ends the request at once with the typed
/// `504 timeout_error` and nothing is dispatched to the sibling: the 503
/// arrives 3.6 s into a 4 s budget. Sabotage: dropping the floor check sends
/// a doomed second dispatch (two calls); pre-repair the sibling got a fresh
/// 4 s and served a 200.
#[tokio::test]
async fn a_fault_with_too_little_budget_left_is_never_redispatched() {
    let request_timeout = Duration::from_secs(4);
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        Some((0, Duration::from_millis(3_600))),
        Arc::new(|index| {
            if index == 0 {
                server_error(503)
            } else {
                ok_json()
            }
        }),
    ))
    .await;
    let mut cfg = pair(server.url());
    cfg.server.stream_idle_timeout_secs = Some(30);
    cfg.server.request_timeout_secs = request_timeout.as_secs();
    let proxy = start_proxy(cfg, StateStore::new_empty()).await;

    let started = Instant::now();
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(json!({})),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(response.status(), 504, "{elapsed:?}");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["type"], "timeout_error");
    assert_eq!(
        calls.len(),
        1,
        "no dispatch is made with less than the floor of the budget left"
    );
    assert!(
        elapsed < request_timeout,
        "the request ended when the fault arrived, without waiting the budget out: {elapsed:?}"
    );
}

/// An event stream is bounded by inactivity, never by total duration: four
/// events 600 ms apart outlive a 1 s request timeout and complete. Sabotage:
/// applying the request deadline to SSE bodies cuts this stream.
#[tokio::test]
async fn an_event_stream_longer_than_the_request_timeout_completes() {
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        None,
        Arc::new(|_| {
            sse(Body::from_stream(async_stream::stream! {
                yield Ok::<_, std::io::Error>(Bytes::from_static(SSE_START.as_bytes()));
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    yield Ok(Bytes::from_static(b"event: ping\ndata: {\"type\":\"ping\"}\n\n"));
                }
                yield Ok(Bytes::from_static(SSE_END.as_bytes()));
            }))
        }),
    ))
    .await;
    let mut cfg = pair(server.url());
    cfg.server.stream_idle_timeout_secs = Some(3);
    cfg.server.request_timeout_secs = 1;
    let proxy = start_proxy(cfg, StateStore::new_empty()).await;

    let started = Instant::now();
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &request(json!({"stream": true})),
    )
    .await;
    assert_eq!(response.status(), 200);
    let text = response.text().await.expect("the stream completes");
    assert!(
        started.elapsed() > Duration::from_secs(1),
        "the stream outlived the request timeout"
    );
    assert!(text.contains("\"message_stop\""), "{text}");
    assert_eq!(calls.len(), 1);
}

// ---------------------------------------------------------------------------
// Step 3: a cut after content began
// ---------------------------------------------------------------------------

/// A transport cut after content was streamed — an upstream abort, then
/// silence past the inactivity timeout — produces zero re-dispatch (the
/// healthy sibling is never called) and only a bounded family bench.
/// Pre-repair the cut left no bench at all.
#[tokio::test]
async fn a_mid_content_cut_produces_zero_redispatch_and_a_bounded_family_bench() {
    for silent in [false, true] {
        let calls = Calls::default();
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(move |_| {
                sse(Body::from_stream(async_stream::stream! {
                    yield Ok::<_, std::io::Error>(Bytes::from_static(SSE_START.as_bytes()));
                    if silent {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        yield Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "synthetic mid-content reset",
                        ));
                    }
                }))
            }),
        ))
        .await;
        let mut cfg = pair(server.url());
        cfg.server.stream_idle_timeout_secs = Some(1);
        let state = StateStore::new_empty();
        let proxy = start_proxy(cfg, state.clone()).await;

        let mut response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &request(json!({"stream": true})),
        )
        .await;
        assert_eq!(response.status(), 200, "headers were already committed");
        let mut received = Vec::new();
        let cut = loop {
            match tokio::time::timeout(Duration::from_secs(10), response.chunk()).await {
                Ok(Ok(Some(chunk))) => received.extend_from_slice(&chunk),
                Ok(Ok(None)) => break false,
                Ok(Err(_)) => break true,
                Err(_) => panic!("silent={silent}: the cut never reached the client"),
            }
        };
        let text = String::from_utf8_lossy(&received);
        assert!(
            text.contains("partial"),
            "silent={silent}: content was streamed first"
        );
        assert!(
            cut,
            "silent={silent}: the client observes the cut as a transport error, not a clean end"
        );
        assert!(
            !text.contains("message_stop"),
            "silent={silent}: the proxy never fabricates a terminal"
        );
        // Give a (forbidden) re-dispatch time to reach the upstream.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            calls.len(),
            1,
            "silent={silent}: zero re-dispatch after content"
        );
        let cut_account = account_of(&calls.bearers()[0]);
        let sibling = if cut_account == "acct-a" {
            "acct-b"
        } else {
            "acct-a"
        };
        assert_short_family_bench(&state, cut_account, FAULT_BENCH_MS);
        assert_no_bench(&state, sibling);
    }
}

// ---------------------------------------------------------------------------
// Steps 4 and 6: client disconnect stops future dispatch
// ---------------------------------------------------------------------------

/// The client gives up while the first attempt is in flight; that attempt
/// then 503s. Nothing may be dispatched afterwards (the request has no owner
/// left), although a replay-safe 503 would otherwise rotate to the sibling.
/// Sabotage: running the serve loop detached from the client connection.
#[tokio::test]
async fn a_client_disconnect_stops_future_dispatch() {
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        Some((0, Duration::from_millis(1_200))),
        Arc::new(move |index| {
            if index == 0 {
                server_error(503)
            } else {
                ok_json()
            }
        }),
    ))
    .await;
    let proxy = start_proxy(pair(server.url()), StateStore::new_empty()).await;
    let impatient = Client::builder()
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    let outcome = impatient
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header(
            "x-api-key",
            isolated_install_identity::managed_local_client_token("claude"),
        )
        .json(&request(json!({})))
        .send()
        .await;
    assert!(outcome.is_err(), "the client cancelled: {outcome:?}");
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(calls.len(), 1, "no dispatch after the client left");
}

// ---------------------------------------------------------------------------
// Step 2: pre-content replay (BEY-7044), and step 5: paid-attempt holds
// ---------------------------------------------------------------------------

const TOKEN_C: &str = "resilience-token-c";
const TOKEN_D: &str = "resilience-token-d";

/// Metadata a stream carries before any content: the start, then a ping.
const PRE_CONTENT: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_pre\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n\
event: ping\ndata: {\"type\": \"ping\"}\n\n";
const OVERLOADED_EVENT: &str = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n";
const API_ERROR_EVENT: &str = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"Internal server error\"}}\n\n";
const TOOL_USE_START: &str = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_pre\",\"name\":\"read_file\",\"input\":{}}}\n\n";

/// The healthy sibling's complete stream.
fn full_stream() -> String {
    format!("{SSE_START}{SSE_END}")
}

/// An event stream that sends `prefix`, then resets the connection.
fn sse_then_reset(prefix: String) -> Response {
    sse(Body::from_stream(async_stream::stream! {
        yield Ok::<_, std::io::Error>(Bytes::from(prefix));
        tokio::time::sleep(Duration::from_millis(50)).await;
        yield Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "synthetic reset",
        ));
    }))
}

fn stream_request(extra: Value) -> Value {
    let mut body = request(extra);
    body["stream"] = json!(true);
    body
}

/// Read a streamed reply to its end: its bytes, and whether it ended in a
/// transport error rather than a clean end.
async fn read_stream(mut response: reqwest::Response) -> (String, bool) {
    let mut received = Vec::new();
    let errored = loop {
        match tokio::time::timeout(Duration::from_secs(15), response.chunk()).await {
            Ok(Ok(Some(chunk))) => received.extend_from_slice(&chunk),
            Ok(Ok(None)) => break false,
            Ok(Err(_)) => break true,
            Err(_) => panic!("the reply stalled"),
        }
    };
    (String::from_utf8_lossy(&received).into_owned(), errored)
}

fn n5xx(state: &StateStore) -> u64 {
    state
        .throughput_window("claude", 3600)
        .iter()
        .map(|bucket| bucket.n5xx)
        .sum()
}

/// BEY-7044: the provider sends `200`, `message_start` and a ping, then the
/// connection resets before any content. Nothing reached the client, so the
/// request is replayed once on the healthy sibling: one completion of the
/// requested model, byte-identical to the sibling's stream (no spliced start,
/// no synthesized stop), and only a short family bench on the cut account.
/// Sabotage: skipping the prefix inspection hands the client the cut.
#[tokio::test]
async fn a_cut_after_headers_before_content_replays_once_on_a_healthy_sibling() {
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        None,
        Arc::new(|index| {
            if index == 0 {
                sse_then_reset(PRE_CONTENT.to_owned())
            } else {
                sse(Body::from(full_stream()))
            }
        }),
    ))
    .await;
    let state = StateStore::new_empty();
    let proxy = start_proxy(pair(server.url()), state.clone()).await;

    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &stream_request(json!({})),
    )
    .await;
    assert_eq!(response.status(), 200);
    let (text, errored) = read_stream(response).await;
    assert!(!errored, "the client never sees the pre-content cut");
    assert_eq!(text, full_stream(), "exactly the sibling's stream, once");
    assert_eq!(calls.len(), 2, "one cut, one completion");
    let bearers = calls.bearers();
    assert_ne!(bearers[0], bearers[1], "the replay went to the sibling");
    assert!(calls.models().iter().all(|model| model == MODEL));
    assert_short_family_bench(&state, account_of(&bearers[0]), FAULT_BENCH_MS);
    assert_no_bench(&state, account_of(&bearers[1]));
}

/// A `200` whose stream is an `overloaded_error` or `api_error` event before
/// any content recovers on the sibling: the client receives only the
/// sibling's stream (Claude Code never counts a 529 strike), the provider
/// error stays visible on the Errors aggregate, and the replaced attempt is
/// on the request log as a typed rejection before output, never a
/// completion. Pre-repair the error event was committed to the client.
#[tokio::test]
async fn a_first_event_overload_on_a_200_recovers_on_a_sibling() {
    for (label, failing) in [
        ("overloaded as the first event", OVERLOADED_EVENT.to_owned()),
        (
            "overloaded after start and ping",
            format!("{PRE_CONTENT}{OVERLOADED_EVENT}"),
        ),
        (
            "api_error after start and ping",
            format!("{PRE_CONTENT}{API_ERROR_EVENT}"),
        ),
    ] {
        let calls = Calls::default();
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(move |index| {
                if index == 0 {
                    sse(Body::from(failing.clone()))
                } else {
                    sse(Body::from(full_stream()))
                }
            }),
        ))
        .await;
        let state = StateStore::new_empty();
        let proxy = start_proxy(pair(server.url()), state.clone()).await;

        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &stream_request(json!({})),
        )
        .await;
        assert_eq!(response.status(), 200, "{label}");
        let (text, errored) = read_stream(response).await;
        assert!(!errored, "{label}");
        assert_eq!(text, full_stream(), "{label}: only the sibling's stream");
        assert_eq!(calls.len(), 2, "{label}");
        let bearers = calls.bearers();
        assert_ne!(bearers[0], bearers[1], "{label}");
        let failed = account_of(&bearers[0]);
        assert_short_family_bench(&state, failed, FAULT_BENCH_MS);
        assert_eq!(n5xx(&state), 1, "{label}: the provider error stays visible");
        let rows = state.recent_requests_snapshot();
        let replaced = rows
            .iter()
            .find(|row| row.account == failed)
            .unwrap_or_else(|| panic!("{label}: the replaced attempt is logged: {rows:?}"));
        let outcome = replaced.outcome.as_ref().expect("typed outcome");
        assert!(outcome.failure.is_some(), "{label}: never a completion");
        assert_eq!(
            outcome.effect,
            throttle::inference_outcome::EffectEvidence::RejectedBeforeOutput,
            "{label}"
        );
        assert_eq!(
            outcome.recovery,
            throttle::inference_outcome::RecoveryAction::Backoff,
            "{label}"
        );
        assert!(!outcome.usage_completeness.is_definitive(), "{label}");
    }
}

/// Once content or tool activity reached the stream, native recovery owns
/// continuation: a later error event or reset is committed exactly as sent,
/// with zero proxy replays and no synthesized `message_stop`. Sabotage:
/// classifying a content or tool block as metadata re-sends these requests.
#[tokio::test]
async fn content_or_tool_activity_then_a_failure_produces_zero_replays() {
    for (label, prefix, reset) in [
        (
            "text then an overloaded event",
            format!("{SSE_START}{OVERLOADED_EVENT}"),
            false,
        ),
        (
            "tool use then an overloaded event",
            format!("{PRE_CONTENT}{TOOL_USE_START}{OVERLOADED_EVENT}"),
            false,
        ),
        (
            "tool use then a reset",
            format!("{PRE_CONTENT}{TOOL_USE_START}"),
            true,
        ),
    ] {
        let calls = Calls::default();
        let sent = prefix.clone();
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(move |index| match (index, reset) {
                (0, true) => sse_then_reset(sent.clone()),
                (0, false) => sse(Body::from(sent.clone())),
                _ => sse(Body::from(full_stream())),
            }),
        ))
        .await;
        let proxy = start_proxy(pair(server.url()), StateStore::new_empty()).await;
        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &stream_request(json!({})),
        )
        .await;
        assert_eq!(response.status(), 200, "{label}");
        let (text, errored) = read_stream(response).await;
        assert_eq!(text, prefix, "{label}: committed exactly as sent");
        assert_eq!(errored, reset, "{label}: a cut still reaches the client");
        assert!(
            !text.contains("message_stop"),
            "{label}: no fabricated terminal"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(calls.len(), 1, "{label}: zero proxy replays");
    }
}

/// Hosted, computer-use, server-bash, code-execution, unknown tool forms and
/// MCP servers are never dispatched twice after a pre-content failure either:
/// the original error stream or cut reaches the client unchanged. The control
/// (client-executed custom tools) is replayed. Sabotage: dropping the
/// replay-safety gate from the prefix inspection re-sends each.
#[tokio::test]
async fn hosted_or_unknown_tool_forms_are_never_dispatched_twice_before_content() {
    let unsafe_forms = [
        json!({"tools": [{"type": "web_search_20250305", "name": "web_search", "max_uses": 1}]}),
        json!({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}),
        json!({"tools": [{"type": "computer_20250124", "name": "computer", "display_width_px": 1024, "display_height_px": 768}]}),
        json!({"tools": [{"type": "bash_20250124", "name": "bash"}]}),
        json!({"tools": [{"type": "code_execution_20250825", "name": "code_execution"}]}),
        json!({"tools": [{"type": "a_future_tool_2027", "name": "future"}]}),
        json!({"tools": [{"name": "client_tool", "input_schema": {"type": "object"}}, "not-an-object"]}),
        json!({"mcp_servers": [{"type": "url", "url": "https://mcp.invalid/sse", "name": "remote"}]}),
    ];
    for form in &unsafe_forms {
        for reset in [false, true] {
            let calls = Calls::default();
            let server = TestServer::start(upstream(
                calls.clone(),
                None,
                Arc::new(move |index| match (index, reset) {
                    (0, true) => sse_then_reset(PRE_CONTENT.to_owned()),
                    (0, false) => sse(Body::from(format!("{PRE_CONTENT}{OVERLOADED_EVENT}"))),
                    _ => sse(Body::from(full_stream())),
                }),
            ))
            .await;
            let proxy = start_proxy(pair(server.url()), StateStore::new_empty()).await;
            let response = post_messages(
                &isolated_install_identity::managed_client(),
                &proxy,
                &stream_request(form.clone()),
            )
            .await;
            assert_eq!(response.status(), 200, "{form} reset={reset}");
            let (text, errored) = read_stream(response).await;
            if reset {
                assert!(errored, "{form}: the cut reaches the client");
                assert_eq!(text, PRE_CONTENT, "{form}");
            } else {
                assert!(!errored, "{form}");
                assert_eq!(
                    text,
                    format!("{PRE_CONTENT}{OVERLOADED_EVENT}"),
                    "{form}: the provider's error stream, unchanged"
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                calls.len(),
                1,
                "{form} reset={reset}: dispatched exactly once"
            );
        }
    }

    // Control: client-executed custom tools are replay-safe.
    let calls = Calls::default();
    let server = TestServer::start(upstream(
        calls.clone(),
        None,
        Arc::new(|index| {
            if index == 0 {
                sse(Body::from(format!("{PRE_CONTENT}{OVERLOADED_EVENT}")))
            } else {
                sse(Body::from(full_stream()))
            }
        }),
    ))
    .await;
    let proxy = start_proxy(pair(server.url()), StateStore::new_empty()).await;
    let custom = json!({"tools": [
        {"name": "read_file", "description": "read", "input_schema": {"type": "object"}},
        {"type": "custom", "name": "write_file", "input_schema": {"type": "object"}}
    ]});
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &stream_request(custom),
    )
    .await;
    let (text, _) = read_stream(response).await;
    assert_eq!(text, full_stream());
    assert_eq!(calls.len(), 2, "custom tools are replayed on the sibling");
}

fn quad(upstream_url: String) -> Config {
    config(
        upstream_url,
        vec![
            oauth_account("acct-a", TOKEN_A),
            oauth_account("acct-b", TOKEN_B),
            oauth_account("acct-c", TOKEN_C),
            oauth_account("acct-d", TOKEN_D),
        ],
    )
}

/// Proxy replays are capped at two per request and live inside the request's
/// one `max_upstream_attempts` ceiling: with four healthy-looking accounts
/// that all overload before content, the third failure reaches the client
/// exactly as the provider sent it (three dispatches, not four); a ceiling of
/// two attempts stops at two; and a 503 and an in-stream failure draw on the
/// same cap. Sabotage: an uncapped or nested replay allowance dispatches to
/// the fourth account.
#[tokio::test]
async fn proxy_replays_are_capped_at_two_inside_the_attempt_ceiling() {
    let overload = format!("{PRE_CONTENT}{OVERLOADED_EVENT}");
    for (label, max_attempts, first_is_503, expected_calls) in [
        ("cap", 8usize, false, 3usize),
        ("ceiling", 2, false, 2),
        ("shared with a 503", 8, true, 3),
    ] {
        let calls = Calls::default();
        let wire = overload.clone();
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(move |index| match index {
                0 if first_is_503 => server_error(503),
                0..=2 => sse(Body::from(wire.clone())),
                _ => sse(Body::from(full_stream())),
            }),
        ))
        .await;
        let mut cfg = quad(server.url());
        cfg.pools.claude.traffic_control.max_upstream_attempts = max_attempts;
        let proxy = start_proxy(cfg, StateStore::new_empty()).await;
        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &stream_request(json!({})),
        )
        .await;
        assert_eq!(response.status(), 200, "{label}");
        let (text, errored) = read_stream(response).await;
        assert!(!errored, "{label}");
        assert_eq!(
            text, overload,
            "{label}: once replay stops, the provider's stream reaches the client unchanged"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(calls.len(), expected_calls, "{label}");
        let bearers = calls.bearers();
        let distinct: std::collections::HashSet<_> = bearers.iter().collect();
        assert_eq!(
            distinct.len(),
            bearers.len(),
            "{label}: one dispatch per account"
        );
    }
}

/// A prefix that reaches the 32 KiB bound before deciding is flushed and the
/// request is never replayed, even though it later proves to be a
/// pre-content overload. Sabotage: lifting the byte bound replays it.
#[tokio::test]
async fn a_prefix_past_the_byte_bound_is_committed_and_never_replayed() {
    let padded = format!(
        "{PRE_CONTENT}: {}\n\n{OVERLOADED_EVENT}",
        "p".repeat(40 * 1024)
    );
    let calls = Calls::default();
    let wire = padded.clone();
    let server = TestServer::start(upstream(
        calls.clone(),
        None,
        Arc::new(move |index| {
            if index == 0 {
                sse(Body::from(wire.clone()))
            } else {
                sse(Body::from(full_stream()))
            }
        }),
    ))
    .await;
    let proxy = start_proxy(pair(server.url()), StateStore::new_empty()).await;
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &proxy,
        &stream_request(json!({})),
    )
    .await;
    let (text, _) = read_stream(response).await;
    assert_eq!(text, padded, "the original prefix is flushed unchanged");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(calls.len(), 1, "a bound disables proxy replay");
}

/// The prefix hold is capped by what is left of the request's shared budget
/// (WP-1 steps 2 and 6), never only by the inspector's own 5 s. With a 2 s
/// request timeout, a replay-safe stream that sends only metadata and then
/// stays silent for 3 s has its headers released inside the configured
/// timeout (about 1.5 s: the budget less the 500 ms re-dispatch floor), and
/// the rest of the provider's stream follows unchanged with no replay. A
/// pre-content overload found inside the capped hold, 700 ms in, still
/// leaves the floor and is replayed on the sibling. Sabotage: the first
/// candidate's fixed 5 s hold kept the headers until the first content event
/// at 3 s, past the 2 s request timeout, and the caller's own header timeout
/// fired first.
#[tokio::test]
async fn a_prefix_hold_never_outlasts_the_remaining_request_budget() {
    let request_timeout = Duration::from_secs(2);
    let content = &SSE_START[SSE_START
        .find("event: content_block_start")
        .expect("the fixture carries content")..];
    let late = format!("{content}{SSE_END}");
    for (label, silence, tail, replayed) in [
        (
            "silent past the capped hold",
            Duration::from_secs(3),
            late,
            false,
        ),
        (
            "overload inside the capped hold",
            Duration::from_millis(700),
            OVERLOADED_EVENT.to_owned(),
            true,
        ),
    ] {
        let calls = Calls::default();
        let first = format!("{PRE_CONTENT}{tail}");
        let server = TestServer::start(upstream(
            calls.clone(),
            None,
            Arc::new(move |index| {
                if index == 0 {
                    let tail = tail.clone();
                    sse(Body::from_stream(async_stream::stream! {
                        yield Ok::<_, std::io::Error>(Bytes::from_static(PRE_CONTENT.as_bytes()));
                        tokio::time::sleep(silence).await;
                        yield Ok(Bytes::from(tail));
                    }))
                } else {
                    sse(Body::from(full_stream()))
                }
            }),
        ))
        .await;
        let mut cfg = pair(server.url());
        cfg.server.stream_idle_timeout_secs = Some(30);
        cfg.server.request_timeout_secs = request_timeout.as_secs();
        let proxy = start_proxy(cfg, StateStore::new_empty()).await;

        let started = Instant::now();
        let response = post_messages(
            &isolated_install_identity::managed_client(),
            &proxy,
            &stream_request(json!({})),
        )
        .await;
        let headers_at = started.elapsed();
        assert_eq!(response.status(), 200, "{label}");
        assert!(
            headers_at < request_timeout,
            "{label}: the hold ended inside the request budget: {headers_at:?}"
        );
        let (text, errored) = read_stream(response).await;
        assert!(!errored, "{label}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        if replayed {
            assert_eq!(text, full_stream(), "{label}: only the sibling's stream");
            assert_eq!(calls.len(), 2, "{label}");
        } else {
            assert_eq!(
                text, first,
                "{label}: the committed stream reaches the client unchanged"
            );
            assert!(
                headers_at >= Duration::from_millis(1_000),
                "{label}: the prefix was still held for a decision: {headers_at:?}"
            );
            assert_eq!(calls.len(), 1, "{label}: a hold that runs out commits");
        }
    }
}

fn overflow_config(daily_budget_usd: f64, warm_start: bool) -> ApiOverflowConfig {
    ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd,
        warmup_requests: if warm_start { 2 } else { 0 },
        warmup_ms: if warm_start { 60_000 } else { 0 },
        ..ApiOverflowConfig::default()
    }
}

fn paid_account(upstream_url: String) -> AccountConfig {
    let mut paid = apikey_account("api-overflow", "sk-resilience-overflow");
    paid.upstream_url = Some(upstream_url);
    paid
}

/// Wait until `calls` has `n` entries (the attempt is then in flight).
async fn await_calls(calls: &Calls, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while calls.len() < n {
        assert!(
            Instant::now() < deadline,
            "the attempt never reached the upstream"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Wait until `account` holds no open reservation (its terminal settled).
async fn await_settled(state: &StateStore, account: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while state.reserved_today_usd(account) > 0.0 {
        assert!(Instant::now() < deadline, "the hold never settled");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// WP-1 step 5 through the serve loop: a dispatched paid attempt keeps its
/// conservative hold. Warm-start sends the request to the metered lane first.
/// When its stream overloads before content the attempt is replaced on the
/// subscription (the paid lane is never dispatched twice), and the replaced
/// attempt's hold is booked in FULL — never released and never reconciled
/// from the start event's input-only usage. A stream that ends after the start
/// without any terminal is committed unchanged (no synthesized stop, no
/// replay) and also books the full hold: a missing terminal is not zero.
/// Sabotage: releasing the hold, or settling it at the start event's usage,
/// turns the spend assertion red.
#[tokio::test]
async fn a_replaced_or_terminal_less_paid_attempt_books_its_full_hold() {
    for (label, paid_wire, replaced) in [
        (
            "overloaded before content",
            format!("{PRE_CONTENT}{OVERLOADED_EVENT}"),
            true,
        ),
        (
            "start, then a clean end with no terminal",
            PRE_CONTENT.to_owned(),
            false,
        ),
    ] {
        let sub_calls = Calls::default();
        let sub = TestServer::start(upstream(
            sub_calls.clone(),
            None,
            Arc::new(|_| sse(Body::from(full_stream()))),
        ))
        .await;
        let paid_calls = Calls::default();
        let paid = TestServer::start(upstream(
            paid_calls.clone(),
            // Keep the paid attempt in flight long enough to read its hold.
            Some((0, Duration::from_millis(400))),
            Arc::new(move |_| sse(Body::from(paid_wire.clone()))),
        ))
        .await;
        let mut cfg = config(
            sub.url(),
            vec![oauth_account("acct-a", TOKEN_A), paid_account(paid.url())],
        );
        cfg.api_overflow = overflow_config(100.0, true);
        let state = StateStore::new_empty();
        let proxy = start_proxy(cfg, state.clone()).await;

        let body = stream_request(json!({}));
        let in_flight = {
            let proxy_url = proxy.url();
            tokio::spawn(async move {
                let response = isolated_install_identity::managed_client()
                    .post(format!("{proxy_url}/v1/messages"))
                    .header("content-type", "application/json")
                    .header("x-throttle-trace", "host/wt/replay-session/agent")
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                read_stream(response).await
            })
        };
        await_calls(&paid_calls, 1).await;
        let hold = state.reserved_today_usd("api-overflow");
        assert!(
            hold > 0.0,
            "{label}: the paid attempt was held before dispatch"
        );
        let (text, errored) = in_flight.await.unwrap();
        assert!(!errored, "{label}");
        if replaced {
            assert_eq!(text, full_stream(), "{label}: served by the subscription");
            assert_eq!(sub_calls.len(), 1, "{label}");
        } else {
            assert_eq!(text, PRE_CONTENT, "{label}: committed exactly as sent");
            assert!(!text.contains("message_stop"), "{label}");
            assert_eq!(sub_calls.len(), 0, "{label}: no replay");
        }
        assert_eq!(paid_calls.len(), 1, "{label}: one paid dispatch");
        await_settled(&state, "api-overflow").await;
        let spend = state.account_spend_today_usd("api-overflow");
        assert!(
            (spend - hold).abs() < 1e-9,
            "{label}: the paid liability is the full hold ({hold}), never less: {spend}"
        );
    }
}

/// A replay that lands on the metered lane needs its own hold from what is
/// left of the enforced budget, before it is dispatched: the subscription's
/// stream overloads before content and the replay spills to the paid lane.
/// With room for a hold it is held (while in flight) and served; with less
/// left than one hold it is never sent. Sabotage: reusing the subscription
/// attempt's (absent) hold, or skipping the reservation for a replay, sends
/// the refused leg to the paid upstream.
#[tokio::test]
async fn a_replay_to_the_paid_lane_needs_its_own_hold_before_dispatch() {
    for (label, budget, admitted) in [("room for a hold", 100.0, true), ("no room", 0.0001, false)]
    {
        let sub_calls = Calls::default();
        let sub = TestServer::start(upstream(
            sub_calls.clone(),
            None,
            Arc::new(|_| sse(Body::from(format!("{PRE_CONTENT}{OVERLOADED_EVENT}")))),
        ))
        .await;
        let paid_calls = Calls::default();
        let paid = TestServer::start(upstream(
            paid_calls.clone(),
            Some((0, Duration::from_millis(400))),
            Arc::new(|_| sse(Body::from(full_stream()))),
        ))
        .await;
        let mut cfg = config(
            sub.url(),
            vec![oauth_account("acct-a", TOKEN_A), paid_account(paid.url())],
        );
        cfg.api_overflow = overflow_config(budget, false);
        let state = StateStore::new_empty();
        let proxy = start_proxy(cfg, state.clone()).await;

        let body = stream_request(json!({}));
        let in_flight = {
            let proxy_url = proxy.url();
            tokio::spawn(async move {
                let response = isolated_install_identity::managed_client()
                    .post(format!("{proxy_url}/v1/messages"))
                    .header("content-type", "application/json")
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                let status = response.status();
                (status, read_stream(response).await)
            })
        };
        if admitted {
            await_calls(&paid_calls, 1).await;
            assert!(
                state.reserved_today_usd("api-overflow") > 0.0,
                "{label}: the replay holds its own budget while in flight"
            );
        }
        let (status, (text, _)) = in_flight.await.unwrap();
        assert!(
            sub_calls.len() >= 1,
            "{label}: the subscription failed first"
        );
        if admitted {
            assert_eq!(status, 200, "{label}");
            assert_eq!(text, full_stream(), "{label}: the paid replay served");
            assert_eq!(paid_calls.len(), 1, "{label}");
            await_settled(&state, "api-overflow").await;
            assert!(
                state.account_spend_today_usd("api-overflow") > 0.0,
                "{label}"
            );
        } else {
            assert_eq!(paid_calls.len(), 0, "{label}: never sent without a hold");
            assert_eq!(state.reserved_today_usd("api-overflow"), 0.0, "{label}");
            assert_eq!(
                state.account_spend_today_usd("api-overflow"),
                0.0,
                "{label}"
            );
        }
    }
}

/// The WP-1 restart falsifier: the provider accepts a paid attempt (headers
/// and `message_start`), the process dies while that attempt is unresolved,
/// and the socket then resets. The restarted proxy reads the durable state
/// with budget for ONE attempt: the first liability survives at its full
/// hold, and the client's retry is refused before any second dispatch. The
/// control proves the budget admits exactly one attempt when no liability
/// survives. Sabotage: dropping orphaned holds at load, or releasing a hold
/// on a reset, lets the second dispatch through. Duplicate settlement after
/// the restart is covered at the money seam
/// (`state::tests::a_restart_keeps_a_dispatched_attempts_hold_and_cannot_refund_it_twice`).
///
/// Not under `redb`: its exclusive file lock makes a second open of a live
/// store read the stale JSON fallback (`Durable::open`'s known limitation),
/// which is not a restart image.
#[tokio::test]
#[cfg(not(feature = "redb"))]
async fn provider_accepts_then_resets_then_the_proxy_restarts_with_budget_for_one_attempt() {
    let dir = std::env::temp_dir().join(format!("throttle-restart-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");

    let sub_calls = Calls::default();
    let sub = TestServer::start(upstream(
        sub_calls.clone(),
        None,
        Arc::new(|_| sse(Body::from(full_stream()))),
    ))
    .await;
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let (reset_tx, reset_rx) = tokio::sync::oneshot::channel::<()>();
    let gates = Arc::new(Mutex::new(Some((accepted_tx, reset_rx))));
    let paid_calls = Calls::default();
    let paid = TestServer::start(upstream(
        paid_calls.clone(),
        None,
        Arc::new(move |index| {
            let gates = (index == 0).then(|| gates.lock().unwrap().take()).flatten();
            match gates {
                Some((accepted, reset)) => sse(Body::from_stream(async_stream::stream! {
                    yield Ok::<_, std::io::Error>(Bytes::from_static(PRE_CONTENT.as_bytes()));
                    let _ = accepted.send(());
                    let _ = reset.await;
                    yield Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "synthetic reset after acceptance",
                    ));
                })),
                None => sse(Body::from(full_stream())),
            }
        }),
    ))
    .await;
    let paid_url = paid.url();

    // The first process: warm-start sends the request to the metered lane.
    let first = StateStore::load(&path);
    let mut cfg = config(
        sub.url(),
        vec![
            oauth_account("acct-a", TOKEN_A),
            paid_account(paid_url.clone()),
        ],
    );
    cfg.api_overflow = overflow_config(100.0, true);
    let proxy = start_proxy(cfg, first.clone()).await;
    let body = stream_request(json!({}));
    let in_flight = {
        let proxy_url = proxy.url();
        let body = body.clone();
        tokio::spawn(async move {
            let response = isolated_install_identity::managed_client()
                .post(format!("{proxy_url}/v1/messages"))
                .header("content-type", "application/json")
                .header("x-throttle-trace", "host/wt/replay-session/agent")
                .json(&body)
                .send()
                .await
                .unwrap();
            read_stream(response).await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), accepted_rx)
        .await
        .expect("the provider accepted the paid attempt")
        .unwrap();
    let hold = first.reserved_today_usd("api-overflow");
    assert!(hold > 0.0, "the accepted attempt is held");

    // The process dies here. The restarted daemon has only the durable state.
    let restarted = StateStore::load(&path);
    assert_eq!(restarted.reserved_today_usd("api-overflow"), 0.0);
    assert!(
        (restarted.account_spend_today_usd("api-overflow") - hold).abs() < 1e-9,
        "the first liability survives the restart at its full hold"
    );

    // The socket now resets. (The old process's own handling replays on the
    // subscription; it never re-sends to the metered lane.)
    let _ = reset_tx.send(());
    let (text, _) = in_flight.await.unwrap();
    assert_eq!(text, full_stream());
    assert_eq!(paid_calls.len(), 1);

    // The restarted daemon, with budget for exactly one attempt.
    let mut cfg = config(paid_url.clone(), vec![paid_account(paid_url.clone())]);
    cfg.api_overflow = overflow_config(hold * 1.5, false);
    let proxy = start_proxy(cfg, restarted.clone()).await;
    let response = post_messages(&isolated_install_identity::managed_client(), &proxy, &body).await;
    assert_ne!(response.status(), 200, "the retry is refused");
    let _ = response.bytes().await;
    assert_eq!(
        paid_calls.len(),
        1,
        "the second dispatch is refused: the surviving liability leaves less than one hold"
    );
    assert!((restarted.account_spend_today_usd("api-overflow") - hold).abs() < 1e-9);
    assert_eq!(restarted.reserved_today_usd("api-overflow"), 0.0);

    // Control: the same budget with no surviving liability admits one attempt.
    let mut cfg = config(paid_url.clone(), vec![paid_account(paid_url.clone())]);
    cfg.api_overflow = overflow_config(hold * 1.5, false);
    let control = start_proxy(cfg, StateStore::new_empty()).await;
    let response = post_messages(
        &isolated_install_identity::managed_client(),
        &control,
        &body,
    )
    .await;
    assert_eq!(response.status(), 200, "one attempt fits the budget");
    let _ = response.bytes().await;
    assert_eq!(paid_calls.len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}
