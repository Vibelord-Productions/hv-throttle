//! Characterization tests for the CURRENT Anthropic pipeline behavior of
//! `proxy_handler` (src/proxy.rs).
//!
//! These pin down observable, end-to-end behavior of the `/v1/messages`
//! Anthropic lane — status codes, response body/stream bytes, the recorded
//! `RequestLog` fields (via `/status` `recent_requests`), the `/throughput`
//! token aggregate, per-account rate-limit window utilization (via `/status`),
//! and which account was selected — so a later refactor that unifies the
//! per-dialect handlers behind a single `Dialect`-driven pipeline (redesign
//! plan §5.1) can be proven behavior-preserving.
//!
//! They intentionally duplicate the harness shape from `tests/integration.rs`
//! (test client → throttle over a real TcpListener → mock upstream over a real
//! TcpListener). Each integration test file is its own crate, so the helpers
//! are copied rather than shared; that keeps this module a standalone snapshot
//! of current behavior that must stay green through the transform.

#[path = "support/provider_fixtures.rs"]
mod provider_fixtures;

#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;

use isolated_install_identity::create_app_with_state;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use reqwest::Client;
use serde_json::json;
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, RoutingStrategy, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::state::StateStore;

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
}

#[derive(Clone)]
struct CapturedRequest {
    headers: reqwest::header::HeaderMap,
    body: Bytes,
    uri: String,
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

async fn capture(req: Request, caps: &Captures) -> Bytes {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    caps.push(CapturedRequest {
        headers: to_reqwest_headers(&parts.headers),
        body: body.clone(),
        uri: parts.uri.to_string(),
    });
    body
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const TOKEN_1: &str = "char-oauth-token-account-1";
const TOKEN_2: &str = "char-oauth-token-account-2";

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
            refresh_token: "char-refresh".into(),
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

/// One-Anthropic-account config against the given upstream, everything else
/// defaulted — the shape `proxy_handler` sees for a plain subscription lane.
fn single_account_cfg(upstream_url: String) -> Config {
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("acct-1", TOKEN_1)],
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 1,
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

/// Poll a JSON endpoint until `pred` accepts the body (recording of streaming
/// usage/request-log entries can trail the client's EOF by a scanner cycle).
async fn poll_json_until(
    client: &Client,
    url: &str,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let mut body = serde_json::Value::Null;
    for _ in 0..50 {
        body = client.get(url).send().await.unwrap().json().await.unwrap();
        if pred(&body) {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    body
}

// ===========================================================================
// 1. Non-streaming /v1/messages 200: body passthrough + account selected
// ===========================================================================

#[tokio::test]
async fn char_non_streaming_200_passthrough_and_records_account() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    axum::Json(json!({
                        "id": "msg_char_ns",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-fable-5",
                        "content": [{"type": "text", "text": "characterized"}],
                        "usage": {"input_tokens": 11, "output_tokens": 7}
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .body(r#"{"model":"claude-fable-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    // Upstream body is returned to the client intact (Anthropic→Anthropic).
    assert_eq!(body["id"], "msg_char_ns");
    assert_eq!(body["type"], "message");
    assert_eq!(body["content"][0]["text"], "characterized");

    // Exactly one upstream request, carrying the account's injected Bearer token.
    assert_eq!(caps.len(), 1);
    assert_eq!(caps.get(0).uri, "/v1/messages");
    assert_eq!(
        caps.get(0).headers.get("authorization").unwrap(),
        &format!("Bearer {TOKEN_1}")
    );

    // Account selection is observable: /status reports the account that served.
    let status: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["last_used_account"], "acct-1");
}

// ===========================================================================
// 2. Streaming SSE passthrough: content-type + byte-preserving stream
// ===========================================================================

const SSE_BODY: &[u8] = b"event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-fable-5\",\"usage\":{\"input_tokens\":11}}}\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Hello\"}}\n\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\n\n\
data: [DONE]\n\n";

#[tokio::test]
async fn char_streaming_sse_passthrough_byte_preserving() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(Bytes::from_static(SSE_BODY)))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-fable-5","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert!(resp.headers()["content-type"]
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
    // The proxy taps the stream for usage but forwards the SSE bytes verbatim.
    let received = resp.bytes().await.unwrap();
    assert_eq!(received.as_ref(), SSE_BODY);
    assert_eq!(caps.len(), 1);
}

// ===========================================================================
// 3. tool_use round-trip: request tool_result and response tool_use preserved
// ===========================================================================

#[tokio::test]
async fn char_tool_use_round_trip_preserved_both_directions() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    // Upstream returns a tool_use content block + stop_reason.
                    axum::Json(json!({
                        "id": "msg_tool",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-fable-5",
                        "stop_reason": "tool_use",
                        "content": [
                            {"type": "text", "text": "let me check"},
                            {
                                "type": "tool_use",
                                "id": "toolu_char_1",
                                "name": "get_weather",
                                "input": {"city": "SF"}
                            }
                        ],
                        "usage": {"input_tokens": 20, "output_tokens": 9}
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Request carries a tools array and a prior tool_result — the full
    // tool-calling shape a Claude Code turn sends.
    let request_body = json!({
        "model": "claude-fable-5",
        "max_tokens": 64,
        "tools": [{
            "name": "get_weather",
            "description": "Get weather",
            "input_schema": {
                "type": "object",
                "properties": {"city": {"type": "string"}},
                "required": ["city"]
            }
        }],
        "messages": [
            {"role": "user", "content": "weather in SF?"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_prev", "name": "get_weather", "input": {"city": "SF"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_prev", "content": "sunny"}
            ]}
        ]
    });
    let raw = serde_json::to_vec(&request_body).unwrap();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(raw.clone())
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);

    // Request direction: the tool-calling body reached upstream byte-for-byte
    // (Anthropic→Anthropic is not re-serialized).
    assert_eq!(caps.get(0).body.as_ref(), raw.as_slice());

    // Response direction: the tool_use block is forwarded to the client intact.
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["stop_reason"], "tool_use");
    let tool_use = &body["content"][1];
    assert_eq!(tool_use["type"], "tool_use");
    assert_eq!(tool_use["id"], "toolu_char_1");
    assert_eq!(tool_use["name"], "get_weather");
    assert_eq!(tool_use["input"]["city"], "SF");
}

// ===========================================================================
// 4. 429 → failover to another account
// ===========================================================================

#[tokio::test]
async fn char_429_fails_over_to_second_account() {
    // Upstream 429s TOKEN_1, serves 200 for anyone else.
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    capture(req, &caps).await;
                    if auth == format!("Bearer {TOKEN_1}") {
                        return (
                            axum::http::StatusCode::TOO_MANY_REQUESTS,
                            axum::Json(json!({
                                "type": "error",
                                "error": {"type": "rate_limit_error", "message": "slow down"}
                            })),
                        )
                            .into_response();
                    }
                    axum::Json(json!({
                        "id": "msg_ok",
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "text", "text": "ok"}]
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;

    let mut cfg = single_account_cfg(upstream.url());
    // Carousel gives deterministic ordering (acct-1 first); short timeout keeps
    // the failover from waiting on cooldowns.
    cfg.server.routing_strategy = RoutingStrategy::Carousel;
    cfg.server.request_timeout_secs = 1;
    cfg.accounts = vec![
        oauth_account("acct-1", TOKEN_1),
        oauth_account("acct-2", TOKEN_2),
    ];

    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"failover"}]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200, "must succeed after failover");

    // Two upstream attempts: acct-1 (429) then acct-2 (200), in order.
    assert_eq!(caps.len(), 2);
    assert_eq!(
        caps.get(0).headers.get("authorization").unwrap(),
        &format!("Bearer {TOKEN_1}")
    );
    assert_eq!(
        caps.get(1).headers.get("authorization").unwrap(),
        &format!("Bearer {TOKEN_2}")
    );

    // The served account is acct-2; acct-1 is left cooling.
    let status: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["last_used_account"], "acct-2");
    let accounts = status["accounts"].as_array().unwrap();
    let a1 = accounts.iter().find(|a| a["name"] == "acct-1").unwrap();
    // A 429 is a per-model-bucket signal: acct-1's model-family bucket cools,
    // but the account stays account-wide available for its other families.
    assert!(
        a1["model_cooldowns"]
            .as_object()
            .map(|m| !m.is_empty())
            .unwrap_or(false),
        "acct-1's model bucket should cool after its 429: {:?}",
        a1["model_cooldowns"]
    );
    assert_eq!(
        a1["status"], "available",
        "a model-scoped 429 must not mark the whole account cooling"
    );
}

// ===========================================================================
// 5. Rate-limit header parsing into per-account window utilization
// ===========================================================================

#[tokio::test]
async fn char_rate_limit_headers_parsed_into_window_utilization() {
    // A healthy 200 that also carries Anthropic unified rate-limit headers.
    // Modest utilization (0.1 / 0.2) so no proactive cooldown is triggered.
    let reset_5h = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let reset_7d = reset_5h + 6 * 24 * 3600;
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    // Header NAMES from the corpus fixture (the real captured
                    // 200 set); utilizations/resets re-anchored to this test.
                    let mut builder = Response::builder()
                        .status(200)
                        .header("content-type", "application/json");
                    for (name, value) in provider_fixtures::corpus_header_pairs(
                        include_str!("fixtures/provider/anthropic/unified-200-allowed.json"),
                        &[
                            (
                                "anthropic-ratelimit-unified-5h-utilization",
                                "0.1".to_owned(),
                            ),
                            ("anthropic-ratelimit-unified-5h-reset", reset_5h.to_string()),
                            (
                                "anthropic-ratelimit-unified-7d-utilization",
                                "0.2".to_owned(),
                            ),
                            ("anthropic-ratelimit-unified-7d-reset", reset_7d.to_string()),
                        ],
                    ) {
                        builder = builder.header(name, value);
                    }
                    builder
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "id": "msg_rl",
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "text", "text": "ok"}],
                                "usage": {"input_tokens": 1, "output_tokens": 1}
                            }))
                            .unwrap(),
                        ))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // The unified headers are parsed and stored as the account's window
    // utilization, surfaced on /status.
    let status = poll_json_until(&client, &format!("{}/status", proxy.url()), |b| {
        b["accounts"][0]["utilization_5h"].as_f64().unwrap_or(0.0) > 0.0
    })
    .await;
    let acct = &status["accounts"][0];
    assert_eq!(acct["name"], "acct-1");
    assert!((acct["utilization_5h"].as_f64().unwrap() - 0.1).abs() < 1e-9);
    assert!((acct["utilization_7d"].as_f64().unwrap() - 0.2).abs() < 1e-9);
    assert_eq!(acct["reset_5h"].as_u64().unwrap(), reset_5h);
    assert_eq!(acct["reset_7d"].as_u64().unwrap(), reset_7d);
    // Nested rate_limit block mirrors the flattened fields and keeps status.
    assert_eq!(acct["rate_limit"]["status_5h"], "allowed");
    // Modest utilization must not cool the account.
    assert_eq!(acct["status"], "available");
}

// ===========================================================================
// 6. Usage/token extraction → RequestLog + /throughput aggregate
// ===========================================================================

#[tokio::test]
async fn char_usage_tokens_extracted_into_request_log_and_throughput() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    axum::Json(json!({
                        "id": "msg_usage",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-fable-5",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {"input_tokens": 11, "output_tokens": 7}
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", "host/wt/sess/agent")
        .header("x-claude-code-session-id", "usage-session")
        .header("x-claude-code-agent-id", "agent-7")
        .header("x-claude-code-parent-agent-id", "agent-root")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Token usage from the response JSON lands in the RequestLog wire fields.
    let status = poll_json_until(&client, &format!("{}/status", proxy.url()), |b| {
        b["recent_requests"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    })
    .await;
    let log = &status["recent_requests"][0];
    assert_eq!(log["input_tokens"], 11);
    assert_eq!(log["output_tokens"], 7);
    assert_eq!(log["status"], 200);
    assert_eq!(log["account"], "acct-1");
    assert_eq!(log["paid"], false);
    assert_eq!(log["session_id"], "usage-session");
    assert_eq!(log["agent_id"], "agent-7");
    assert_eq!(log["parent_agent_id"], "agent-root");
    assert_eq!(log["trace"], "host/wt/sess/agent");
    assert!(log["ttfb_ms"].as_u64().unwrap() > 0);

    // The same tokens feed the subscription lane of the /throughput aggregate.
    let throughput = poll_json_until(&client, &format!("{}/throughput", proxy.url()), |b| {
        b["totals"]["reqs"].as_u64() == Some(1)
    })
    .await;
    let totals = &throughput["totals"];
    assert_eq!(totals["reqs"], 1);
    assert_eq!(totals["sub_in"], 11);
    assert_eq!(totals["sub_out"], 7);
    assert_eq!(totals["paid_in"], 0);
    assert_eq!(totals["paid_out"], 0);
    assert_eq!(totals["n429"], 0);
}

// ===========================================================================
// 7. Requested-vs-served model recording
// ===========================================================================

#[tokio::test]
async fn char_requested_vs_served_model_recorded() {
    // Client asks for claude-fable-5; upstream reports a DIFFERENT served model
    // in the response `model` field.
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    axum::Json(json!({
                        "id": "msg_served",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-opus-4-8",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {"input_tokens": 3, "output_tokens": 2}
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // requested_model = the client's model; model = the served model reported
    // by the upstream response (served wins for the log).
    let status = poll_json_until(&client, &format!("{}/status", proxy.url()), |b| {
        b["recent_requests"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    })
    .await;
    let log = &status["recent_requests"][0];
    assert_eq!(log["requested_model"], "claude-fable-5");
    assert_eq!(log["model"], "claude-opus-4-8");
}

// ---------------------------------------------------------------------------
// BEY-7279: app starts never meet a busy install identity
// ---------------------------------------------------------------------------

/// Every app in this file starts through `isolated_install_identity`, which
/// establishes one install identity per process under a scratch root. Under
/// an ambient identity lock held by another process, as a sibling test
/// process holds it in the Bazel sqlite tier, eight apps still start at once;
/// the production constructor is the control and is refused there.
#[cfg(target_os = "linux")]
#[test]
fn concurrent_app_starts_never_meet_a_busy_install_identity() {
    isolated_install_identity::detect_concurrent_app_starts("isolated_identity_detector_child");
}

/// The detector's child (a no-op in an ordinary run).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_identity_detector_child() {
    let config = || single_account_cfg("http://127.0.0.1:9".to_owned());
    isolated_install_identity::detector_child(
        isolated_install_identity::DETECTOR_APPS,
        || create_app_with_state(config(), StateStore::new_empty(), None).map(drop),
        || {
            throttle::proxy::create_app_with_state(config(), StateStore::new_empty(), None)
                .map(drop)
        },
    );
}
