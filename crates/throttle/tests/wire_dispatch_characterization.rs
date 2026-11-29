//! Characterization tests pinning the CURRENT wire-translation DISPATCH matrix:
//! which translator fires end-to-end for each (inbound client protocol ×
//! selected account protocol) combination.
//!
//! Today the dispatch is resolved by `WireBridge::select` and applied by
//! `WireBridge::translate_request` / `translate_response` inside
//! the production pipeline, including the direct and in-process
//! `openai_compat_handler` routes. The external Anthropic-URL compatibility path
//! retains its private HTTP adapter, while Codex `forward_codex` remains
//! byte-transparent.
//!
//! These tests drive the REAL app over TCP (test client → throttle → mock
//! upstream) and assert, for each combo, both directions of the transform:
//!   - the request body shape + path + header treatment sent UPSTREAM, and
//!   - the response body shape + Content-Type returned to the CLIENT.
//!
//! Non-deterministic ids are masked exactly as the translate-golden suite masks
//! them, so the #2 WireBridge consolidation is provably equivalent: any drift in
//! WHICH translator fires for a combo trips an assertion here.
//!
//! Combo coverage (see the module-tail report comment):
//!   1. Anthropic client → Anthropic account          — Passthrough (no xlate)
//!   2. Anthropic client → chatgpt.com (Provider::OpenAI) — AnthropicToChatgpt
//!   3. Anthropic client → OpenAI-compat account       — AnthropicToOpenai
//!   4. OpenAI client (/v1/chat/completions) → Anthropic — openai_compat_handler
//!   5. Codex client → Codex account                    — forward_codex (bytes)
//!   6. OpenAI client → chatgpt.com account              — composed bridge
//!
//! Self-contained: each tests/ file is its own crate, so the harness shape is
//! duplicated from tests/integration.rs / proxy_anthropic_characterization.rs.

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
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use throttle::config::{AccountConfig, ApiOverflowConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::pricing::{strict_api_cost_usd, TokenSpend};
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
        Self::start_on(app, listener)
    }

    fn start_on(app: Router, listener: TcpListener) -> Self {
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

impl CapturedRequest {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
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

async fn capture(req: Request, caps: &Captures) {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    caps.push(CapturedRequest {
        headers: to_reqwest_headers(&parts.headers),
        body,
        uri: parts.uri.to_string(),
    });
}

/// The uuid/id masking used by the translate-golden suite, so response bodies
/// carrying generated ids compare stably.
fn mask(s: &str) -> String {
    use regex::Regex;
    let uuid = Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let chatcmpl = Regex::new(r"chatcmpl-[0-9a-f]{8}").unwrap();
    let msg = Regex::new(r"msg_[0-9a-f]{8}").unwrap();
    let s = uuid.replace_all(s, "UUID");
    let s = chatcmpl.replace_all(&s, "chatcmpl-XXXXXXXX");
    let s = msg.replace_all(&s, "msg_XXXXXXXX");
    s.into_owned()
}

fn masked_pretty(v: &Value) -> String {
    mask(&serde_json::to_string_pretty(v).unwrap())
}

// ---------------------------------------------------------------------------
// Config / account fixtures
// ---------------------------------------------------------------------------

const TOKEN: &str = "wire-dispatch-token";

fn oauth_cred(token: &str, chatgpt_account: Option<&str>) -> Credential {
    Credential::Oauth(OAuthCredential {
        email: None,
        access_token: token.into(),
        refresh_token: "wire-refresh".into(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: chatgpt_account.map(ToOwned::to_owned),
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

fn account(
    name: &str,
    provider: Provider,
    upstream: &str,
    model: Option<&str>,
    chatgpt_account: Option<&str>,
) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider,
        credential: Some(oauth_cred(TOKEN, chatgpt_account)),
        broker_lease: None,
        upstream_url: Some(upstream.to_owned()),
        model: model.map(ToOwned::to_owned),
    }
}

fn cfg(accounts: Vec<AccountConfig>, server_upstream: String) -> Config {
    Config {
        server: ServerConfig {
            upstream_url: server_upstream,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts,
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

/// Every app in this file uses the scratch identity fixture. The guard runs
/// the entire file under a held ambient identity lock with redirected paths.
/// The production constructor proves that an unisolated app is still refused.
#[cfg(target_os = "linux")]
#[test]
fn wire_dispatch_tests_never_touch_the_production_install_identity_path() {
    isolated_install_identity::detect_concurrent_app_starts(
        "wire_dispatch_identity_detector_child",
    );
}

/// Runs only when the guard starts this test binary with redirected paths.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_dispatch_identity_detector_child() {
    let suite = std::sync::OnceLock::new();
    let config = || {
        let upstream = "http://127.0.0.1:9";
        cfg(
            vec![account(
                "wire-identity-detector",
                Provider::Anthropic,
                upstream,
                None,
                None,
            )],
            upstream.into(),
        )
    };
    isolated_install_identity::detector_child(
        isolated_install_identity::DETECTOR_APPS,
        || {
            let _started = create_app_with_state(config(), StateStore::new_empty(), None)?;
            // The detector invokes this closure only after it verifies the
            // redirected paths. Descendants inherit those paths and meet the
            // same held lock. Skip both guard entries to prevent recursion.
            let output = suite.get_or_init(|| {
                throttle_base::ordinary_child_command(std::env::current_exe().unwrap())
                    .args([
                        "--skip",
                        "wire_dispatch_tests_never_touch_the_production_install_identity_path",
                        "--skip",
                        "wire_dispatch_identity_detector_child",
                        "--test-threads=16",
                    ])
                    .output()
                    .expect("run every wire-dispatch test under the held ambient identity lock")
            });
            anyhow::ensure!(
                output.status.success(),
                "wire-dispatch tests touched the held ambient identity or failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(())
        },
        || {
            throttle::proxy::create_app_with_state(config(), StateStore::new_empty(), None)
                .map(drop)
        },
    );
}

async fn post_messages(proxy: &TestServer, body: Value) -> reqwest::Response {
    isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
        .json(&body)
        .send()
        .await
        .unwrap()
}

// ===========================================================================
// Combo 1: Anthropic client -> Anthropic account  ==>  Passthrough (no xlate)
// ===========================================================================

#[tokio::test]
async fn combo1_anthropic_to_anthropic_is_byte_passthrough() {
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
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "id": "msg_upstream_native",
                                "type": "message",
                                "role": "assistant",
                                "model": "claude-fable-5",
                                "content": [{"type": "text", "text": "native"}],
                                "usage": {"input_tokens": 3, "output_tokens": 2}
                            }))
                            .unwrap(),
                        ))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    // A body with an exotic key ordering + extra field: passthrough must NOT
    // re-serialize it — the exact bytes reach upstream.
    let raw = br#"{"model":"claude-fable-5","max_tokens":16,"zzz_extra":1,"tools":[{"name":"mcp__throttle__demo__read","description":"read","input_schema":{"type":"object"},"defer_loading":true}],"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"tool_reference","tool_name":"mcp__throttle__demo__read"}]}]}]}"#;
    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header(
            "anthropic-beta",
            "claude-code-20250219,advanced-tool-use-2025-11-20",
        )
        .body(raw.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // REQUEST direction: byte-identical, path unchanged, anthropic-version kept.
    let up = caps.get(0);
    assert_eq!(
        up.uri, "/v1/messages",
        "path is not rewritten for passthrough"
    );
    assert_eq!(
        up.body.as_ref(),
        raw.as_slice(),
        "Anthropic->Anthropic forwards the request body byte-for-byte"
    );
    assert_eq!(
        up.headers.get("anthropic-version").unwrap(),
        "2023-06-01",
        "anthropic-* headers survive on the passthrough bridge"
    );
    assert_eq!(
        up.headers.get("anthropic-beta").unwrap(),
        "claude-code-20250219,advanced-tool-use-2025-11-20,oauth-2025-04-20",
        "the verified Claude Tool Search beta survives beside the exact OAuth attachment beta"
    );
    assert_eq!(up.json()["tools"][0]["defer_loading"], true);
    assert_eq!(
        up.json()["messages"][0]["content"][0]["content"][0]["type"],
        "tool_reference"
    );

    // RESPONSE direction: upstream JSON returned intact (id preserved, not
    // re-minted by any translator).
    let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
    let body: Value = resp.json().await.unwrap();
    assert!(ct.contains("application/json"));
    assert_eq!(body["id"], "msg_upstream_native");
    assert_eq!(body["content"][0]["text"], "native");
    assert_eq!(caps.len(), 1);
}

// ===========================================================================
// Combo 2: Anthropic client -> chatgpt.com account  ==>  AnthropicToChatgpt
// ===========================================================================

#[tokio::test]
async fn combo2_anthropic_to_chatgpt_translates_both_directions() {
    let caps = Captures::default();
    // chatgpt.com backend serves /backend-api/conversation. (The sentinel GET to
    // /backend-api/sentinel/chat-requirements 404s from this router, so the
    // handler simply forwards without a sentinel header — fine for dispatch.)
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/conversation",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    // chatgpt.com non-streaming response shape.
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "message": {"content": {"parts": ["hi from chatgpt"]}}
                            }))
                            .unwrap(),
                        ))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "chatgpt-1",
        Provider::OpenAI,
        &upstream.url(),
        None,
        Some("workspace-abc"),
    )];
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = post_messages(
        &proxy,
        json!({
            "model": "claude-fable-5",
            "max_tokens": 16,
            "system": "be terse",
            "messages": [{"role": "user", "content": "hello"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), 200);

    // REQUEST direction: translate_anthropic_req_to_chatgpt fired; path rewritten
    // to /backend-api/conversation; anthropic-* headers stripped.
    let up = caps.get(0);
    assert_eq!(up.uri, "/backend-api/conversation");
    let jbody = up.json();
    assert_eq!(jbody["action"], "next", "chatgpt request envelope");
    assert_eq!(jbody["system_prompt"], "be terse");
    assert_eq!(jbody["messages"][0]["author"]["role"], "user");
    assert_eq!(jbody["messages"][0]["content"]["parts"][0], "hello");
    assert!(
        up.headers.get("anthropic-version").is_none(),
        "anthropic-version stripped for chatgpt.com"
    );
    assert!(
        up.headers.get("anthropic-beta").is_none(),
        "anthropic-beta stripped for chatgpt.com"
    );

    // RESPONSE direction: chatgpt->anthropic; Content-Type forced application/json.
    let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(ct.contains("application/json"));
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        masked_pretty(&body),
        masked_pretty(&json!({
            "id": "msg_XXXXXXXX",
            "type": "message",
            "role": "assistant",
            "model": "claude-fable-5",
            "content": [{"type": "text", "text": "hi from chatgpt"}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": 0, "output_tokens": 0}
        })),
        "response is the chatgpt->anthropic transform (uuid-masked)"
    );
}

// ===========================================================================
// Combo 2b: OpenAI client -> chatgpt.com  ==>  composed request + response
// ===========================================================================

#[tokio::test]
async fn direct_openai_client_to_chatgpt_composes_request_and_response() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/conversation",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "message": {"content": {"parts": ["direct composed reply"]}}
                            }))
                            .unwrap(),
                        ))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "chatgpt-direct-openai",
        Provider::OpenAI,
        &upstream.url(),
        None,
        Some("workspace-direct"),
    )];
    // No Anthropic base URL: `/v1/chat/completions` enters the ordinary
    // pipeline as an OpenAI client and must exercise both arms of
    // OpenaiCompatToChatgpt directly.
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "gpt-4o-mini",
            "max_tokens": 16,
            "messages": [
                {"role": "system", "content": "preserve the first translation leg"},
                {"role": "user", "content": "direct composed request"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let up = caps.get(0);
    assert_eq!(up.uri, "/backend-api/conversation");
    let request = up.json();
    assert_eq!(request["action"], "next");
    assert_eq!(
        request["model"], "gpt-4o-mini",
        "OpenAI-to-Anthropic model mapping must precede the ChatGPT mapping"
    );
    assert_eq!(
        request["system_prompt"], "preserve the first translation leg",
        "the OpenAI system message must become Anthropic system authority"
    );
    assert_eq!(request["messages"].as_array().unwrap().len(), 1);
    assert_eq!(request["messages"][0]["author"]["role"], "user");
    assert_eq!(
        request["messages"][0]["content"]["parts"][0],
        "direct composed request"
    );

    let content_type = resp.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(content_type.contains("application/json"));
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "direct composed reply"
    );
    assert!(body.get("message").is_none(), "raw ChatGPT envelope leaked");
    assert_eq!(caps.len(), 1);
}

// ===========================================================================
// Combo 3: Anthropic client -> OpenAI-compat account  ==>  AnthropicToOpenai
// ===========================================================================

#[tokio::test]
async fn combo3_anthropic_to_openai_compat_translates_both_directions() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/chat/completions",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "id": "chatcmpl-abc",
                                "choices": [{
                                    "index": 0,
                                    "finish_reason": "stop",
                                    "message": {"role": "assistant", "content": "compat reply"}
                                }],
                                "usage": {"prompt_tokens": 5, "completion_tokens": 4}
                            }))
                            .unwrap(),
                        ))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    // Model pin => deterministic resolved target_model.
    let accounts = vec![account(
        "compat-1",
        Provider::OpenAIApi,
        &upstream.url(),
        Some("gpt-4o-mini"),
        None,
    )];
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = post_messages(
        &proxy,
        json!({
            "model": "claude-fable-5",
            "max_tokens": 24,
            "system": "sys",
            "messages": [{"role": "user", "content": "hey"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), 200);

    // REQUEST direction: translate_anthropic_req_to_openai fired with the resolved
    // target_model; path /v1/chat/completions; anthropic-* stripped.
    let up = caps.get(0);
    assert_eq!(up.uri, "/v1/chat/completions");
    let jbody = up.json();
    assert_eq!(
        jbody["model"], "gpt-4o-mini",
        "resolved target_model (account pin) is what goes upstream"
    );
    assert_eq!(jbody["messages"][0]["role"], "system");
    assert_eq!(jbody["messages"][0]["content"], "sys");
    assert_eq!(jbody["messages"][1]["role"], "user");
    assert_eq!(jbody["messages"][1]["content"], "hey");
    assert_eq!(jbody["max_tokens"], 24);
    assert!(up.headers.get("anthropic-version").is_none());
    assert!(up.headers.get("anthropic-beta").is_none());

    // RESPONSE direction: openai->anthropic; Content-Type forced application/json.
    let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(ct.contains("application/json"));
    let body: Value = resp.json().await.unwrap();
    assert!(
        body["id"].as_str().unwrap().starts_with("msg_"),
        "response id re-minted to Anthropic msg_ shape"
    );
    assert_eq!(body["type"], "message");
    assert_eq!(body["content"][0]["type"], "text");
    assert_eq!(body["content"][0]["text"], "compat reply");
    assert_eq!(body["stop_reason"], "end_turn");
    assert_eq!(body["usage"]["input_tokens"], 5);
    assert_eq!(body["usage"]["output_tokens"], 4);
}

// ===========================================================================
// Combo 3b: streaming Content-Type forcing on the OpenAI-compat bridge
// ===========================================================================

const OPENAI_SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"completion_tokens\":2}}\n\n\
data: [DONE]\n\n";

#[tokio::test]
async fn combo3b_openai_compat_streaming_forces_event_stream_content_type() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/chat/completions",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(OPENAI_SSE))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "compat-stream",
        Provider::OpenAIApi,
        &upstream.url(),
        Some("gpt-4o-mini"),
        None,
    )];
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = post_messages(
        &proxy,
        json!({
            "model": "claude-fable-5",
            "max_tokens": 24,
            "stream": true,
            "messages": [{"role": "user", "content": "hey"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), 200);

    // Upstream saw a streaming OpenAI request.
    let up = caps.get(0);
    assert_eq!(up.uri, "/v1/chat/completions");
    assert_eq!(up.json()["stream"], true);

    // Client Content-Type is forced to text/event-stream and the bytes are the
    // openai->anthropic SSE transform (contains Anthropic event framing).
    let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(
        ct.contains("text/event-stream"),
        "streaming cross-protocol response forces text/event-stream, got {ct}"
    );
    let sse = resp.text().await.unwrap();
    assert!(
        sse.contains("message_start"),
        "translated stream carries Anthropic SSE events, got:\n{sse}"
    );
    assert!(sse.contains("content_block_delta"));
}

// The response translator is a presentation boundary, not provider-accounting
// authority. These cases deliberately make translated missing usage and
// translated observed-zero usage byte-identical; only the provider-native
// evidence carried across the bridge can distinguish the safe settlements.
#[derive(Clone, Copy, Debug)]
enum PaidOpenaiUsageCase {
    ExactCached,
    Missing,
    InvalidCached,
    ObservedZero,
}

impl PaidOpenaiUsageCase {
    fn label(self) -> &'static str {
        match self {
            Self::ExactCached => "exact-cached",
            Self::Missing => "missing",
            Self::InvalidCached => "invalid-cached",
            Self::ObservedZero => "observed-zero",
        }
    }

    fn provider_usage(self) -> Option<Value> {
        match self {
            Self::ExactCached => Some(json!({
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "prompt_tokens_details": {"cached_tokens": 60}
            })),
            Self::Missing => None,
            Self::InvalidCached => Some(json!({
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "prompt_tokens_details": {"cached_tokens": 101}
            })),
            Self::ObservedZero => Some(json!({
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "prompt_tokens_details": {"cached_tokens": 0}
            })),
        }
    }

    fn expected_tokens(self) -> (u64, u64, u64, Option<u64>) {
        match self {
            Self::ExactCached => (40, 60, 20, Some(20)),
            Self::Missing => (0, 0, 0, None),
            Self::InvalidCached => (100, 0, 20, Some(20)),
            Self::ObservedZero => (0, 0, 0, Some(0)),
        }
    }

    fn expected_spend(self, captured_hold: f64) -> f64 {
        let spend = match self {
            Self::ExactCached => TokenSpend {
                input: 40,
                cache_read: 60,
                cache_creation: 0,
                cache_creation_1h: 0,
                output: 20,
            },
            Self::InvalidCached => TokenSpend::uncached(100, 20),
            Self::ObservedZero => TokenSpend::default(),
            Self::Missing => return captured_hold,
        };
        strict_api_cost_usd("gpt-4o-mini", spend).expect("fixture model is strictly priced")
    }
}

fn openai_provider_response(case: PaidOpenaiUsageCase, streaming: bool) -> Response {
    let usage = case.provider_usage();
    if streaming {
        let first = json!({
            "id": "chatcmpl-paid",
            "model": "gpt-4o-mini",
            "choices": [{"index": 0, "delta": {"content": "paid reply"}}]
        });
        let mut terminal = json!({
            "id": "chatcmpl-paid",
            "model": "gpt-4o-mini",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
        });
        if let Some(usage) = usage {
            terminal["usage"] = usage;
        }
        return Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(Body::from(format!(
                "data: {first}\n\ndata: {terminal}\n\ndata: [DONE]\n\n"
            )))
            .unwrap();
    }

    let mut body = json!({
        "id": "chatcmpl-paid",
        "model": "gpt-4o-mini",
        "choices": [{
            "index": 0,
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": "paid reply"}
        }]
    });
    if let Some(usage) = usage {
        body["usage"] = usage;
    }
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn paid_openai_translation_preserves_native_usage_model_and_missing_vs_zero() {
    const ACCOUNT: &str = "compat-paid";
    for streaming in [false, true] {
        for case in [
            PaidOpenaiUsageCase::ExactCached,
            PaidOpenaiUsageCase::Missing,
            PaidOpenaiUsageCase::InvalidCached,
            PaidOpenaiUsageCase::ObservedZero,
        ] {
            let state = StateStore::new_empty();
            let captured_hold = Arc::new(Mutex::new(None::<f64>));
            let upstream = TestServer::start(Router::new().route(
                "/v1/chat/completions",
                post({
                    let state = state.clone();
                    let captured_hold = Arc::clone(&captured_hold);
                    move |req: Request| {
                        let state = state.clone();
                        let captured_hold = Arc::clone(&captured_hold);
                        async move {
                            let body = axum::body::to_bytes(req.into_body(), usize::MAX)
                                .await
                                .unwrap();
                            assert!(!body.is_empty(), "the real translated request arrived");
                            let hold = state.reserved_today_usd(ACCOUNT);
                            assert!(hold > 0.0, "the paid hold precedes provider dispatch");
                            *captured_hold.lock().unwrap() = Some(hold);
                            openai_provider_response(case, streaming)
                        }
                    }
                }),
            ))
            .await;

            let mut paid = account(
                ACCOUNT,
                Provider::OpenAIApi,
                &upstream.url(),
                Some("gpt-4o-mini"),
                None,
            );
            paid.plan_type = "api-overflow".into();
            paid.credential = Some(Credential::Apikey {
                key: "sk-openai-paid".into(),
            });
            let mut config = cfg(vec![paid], upstream.url());
            config.api_overflow = ApiOverflowConfig {
                enabled: true,
                account: Some(ACCOUNT.into()),
                daily_budget_usd: 100.0,
                budget_explicit: true,
                warmup_requests: 0,
                warmup_ms: 0,
                max_output_tokens: 64,
                reservation_output_tokens: 32,
                ..ApiOverflowConfig::default()
            };
            let (app, _, _) = create_app_with_state(config, state.clone(), None).unwrap();
            let proxy = TestServer::start(app).await;

            let response = post_messages(
                &proxy,
                json!({
                    "model": "claude-fable-5",
                    "max_tokens": 24,
                    "stream": streaming,
                    "messages": [{"role": "user", "content": "paid translation"}]
                }),
            )
            .await;
            assert_eq!(
                response.status(),
                200,
                "{} {case:?}",
                if streaming { "SSE" } else { "JSON" }
            );
            let client_body = response.bytes().await.unwrap();
            assert!(
                !client_body.is_empty(),
                "translated client body is delivered"
            );

            let hold = captured_hold
                .lock()
                .unwrap()
                .expect("upstream captured the live pre-dispatch hold");
            let expected_spend = case.expected_spend(hold);
            let actual_spend = state.account_spend_today_usd(ACCOUNT);
            assert!(
                (actual_spend - expected_spend).abs() < 1e-12,
                "{} {} settled ${actual_spend}, expected ${expected_spend} (hold ${hold})",
                if streaming { "SSE" } else { "JSON" },
                case.label()
            );
            assert_eq!(
                state.reserved_today_usd(ACCOUNT),
                0.0,
                "the terminal consumes the paid hold exactly once"
            );
            assert!(
                (state.savings_snapshot().today_paid_usd - expected_spend).abs() < 1e-12,
                "global paid spend uses the same settlement"
            );

            let rows = state.recent_requests_snapshot();
            assert_eq!(rows.len(), 1, "one translated request has one terminal row");
            let row = &rows[0];
            let (input, cache_read, output, delivered) = case.expected_tokens();
            assert_eq!(row.model, "gpt-4o-mini", "provider model remains authority");
            assert_eq!(row.input_tokens, input);
            assert_eq!(row.cache_read_tokens, cache_read);
            assert_eq!(row.cache_creation_tokens, 0);
            assert_eq!(row.output_tokens, output);
            assert_eq!(row.delivered_output_tokens, delivered);
        }
    }
}

// ===========================================================================
// Combo 4: OpenAI client (/v1/chat/completions) -> Anthropic
//          ==> openai_compat_handler third path (translate_to_anthropic up,
//              anthropic->openai back)
// ===========================================================================

#[tokio::test]
async fn combo4_openai_compat_handler_non_streaming_translates_both_directions() {
    let caps = Captures::default();
    // This path forwards straight to {anthropic_base_url}/v1/messages, NOT via
    // the account pool. Upstream returns an Anthropic-shaped response.
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    axum::Json(json!({
                        "id": "msg_native_anth",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-fable-5",
                        "content": [{"type": "text", "text": "anthropic says hi"}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 9, "output_tokens": 6}
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;
    // A single (unused-by-this-path) anthropic account; the decisive knob is the
    // anthropic_base_url = Some(...) which routes /v1/chat/completions through
    // openai_compat_handler's third path.
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let (app, _, _) = create_app_with_state(
        cfg(accounts, upstream.url()),
        StateStore::new_empty(),
        Some(upstream.url()),
    )
    .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "hey"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // REQUEST direction: translate_to_anthropic fired; posted to /v1/messages
    // with an Anthropic-shaped body.
    let up = caps.get(0);
    assert_eq!(up.uri, "/v1/messages");
    let jbody = up.json();
    assert_eq!(jbody["system"], "sys", "system role folded into `system`");
    assert_eq!(jbody["messages"][0]["role"], "user");
    assert_eq!(jbody["messages"][0]["content"], "hey");
    assert_eq!(
        up.headers.get("x-throttle-compat").unwrap(),
        "openai",
        "openai_compat_handler stamps the compat marker"
    );

    // RESPONSE direction: anthropic->openai (translate_from_anthropic).
    let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(ct.contains("application/json"));
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(body["choices"][0]["message"]["role"], "assistant");
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "anthropic says hi"
    );
    assert_eq!(body["choices"][0]["finish_reason"], "stop");
    assert_eq!(body["usage"]["prompt_tokens"], 9);
    assert_eq!(body["usage"]["completion_tokens"], 6);
}

#[tokio::test]
async fn combo4b_openai_compat_handler_streaming_forces_event_stream() {
    let caps = Captures::default();
    // Anthropic SSE upstream; the handler translates it to an OpenAI SSE stream.
    let anth_sse: &str = "event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-fable-5\",\"usage\":{\"input_tokens\":2}}}\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n\
event: message_stop\n\
data: {\"type\":\"message_stop\"}\n\n";
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            let sse = anth_sse.to_owned();
            move |req: Request| {
                let caps = caps.clone();
                let sse = sse.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(sse))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let (app, _, _) = create_app_with_state(
        cfg(accounts, upstream.url()),
        StateStore::new_empty(),
        Some(upstream.url()),
    )
    .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [{"role": "user", "content": "hey"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let up = caps.get(0);
    assert_eq!(up.uri, "/v1/messages");
    assert_eq!(up.json()["stream"], true, "stream flag carried upstream");

    let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(
        ct.contains("text/event-stream"),
        "streaming compat response forces text/event-stream, got {ct}"
    );
    let sse = resp.text().await.unwrap();
    assert!(
        sse.contains("chat.completion.chunk"),
        "translated stream carries OpenAI chunk objects, got:\n{sse}"
    );
}

const REVERSE_ANTHROPIC_USAGE_SSE: &str = "event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-fable-5\",\"usage\":{\"input_tokens\":2}}}\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n";

const REVERSE_ANTHROPIC_STOP_SSE: &str = "event: message_stop\n\
data: {\"type\":\"message_stop\"}\n\n";

async fn self_loopback_app(
    upstream: &TestServer,
    selected_account: AccountConfig,
) -> (Router, StateStore, TcpListener) {
    // Pre-bind so `anthropic_base_url` names this proxy's exact authority. This
    // drives the production self-loopback fold through run_pipeline, account
    // selection, WireBridge response translation, and the completion tap.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own_addr = listener.local_addr().unwrap();
    let mut config = cfg(vec![selected_account], upstream.url());
    config.server.port = own_addr.port();
    let state = StateStore::new_empty();
    let (app, _, _) =
        create_app_with_state(config, state.clone(), Some(format!("http://{own_addr}"))).unwrap();
    (app, state, listener)
}

async fn reverse_anthropic_stream_app(upstream: &TestServer) -> (Router, StateStore, TcpListener) {
    self_loopback_app(
        upstream,
        account(
            "anthropic-reverse",
            Provider::Anthropic,
            &upstream.url(),
            None,
            None,
        ),
    )
    .await
}

async fn reverse_anthropic_stream_proxy(upstream: &TestServer) -> (TestServer, StateStore) {
    let (app, state, listener) = reverse_anthropic_stream_app(upstream).await;
    (TestServer::start_on(app, listener), state)
}

async fn reverse_anthropic_stream_proxy_with_response_capture(
    upstream: &TestServer,
) -> (
    TestServer,
    StateStore,
    tokio::sync::oneshot::Receiver<Response>,
) {
    let (app, state, listener) = reverse_anthropic_stream_app(upstream).await;
    start_app_with_response_capture(app, state, listener)
}

fn start_app_with_response_capture(
    app: Router,
    state: StateStore,
    listener: TcpListener,
) -> (
    TestServer,
    StateStore,
    tokio::sync::oneshot::Receiver<Response>,
) {
    let (response_tx, response_rx) = tokio::sync::oneshot::channel();
    let response_tx = Arc::new(Mutex::new(Some(response_tx)));
    let captured_app = app.layer(axum::middleware::from_fn(
        move |req: Request, next: axum::middleware::Next| {
            let response_tx = Arc::clone(&response_tx);
            async move {
                let response = next.run(req).await;
                let sender = response_tx
                    .lock()
                    .unwrap()
                    .take()
                    .expect("capture exactly one final routed response");
                assert!(
                    sender.send(response).is_ok(),
                    "the response-body owner must still be awaiting capture"
                );
                axum::http::StatusCode::NO_CONTENT.into_response()
            }
        },
    ));
    (
        TestServer::start_on(captured_app, listener),
        state,
        response_rx,
    )
}

async fn post_reverse_anthropic_stream(proxy: &TestServer) -> reqwest::Response {
    isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "claude-fable-5",
            "max_tokens": 24,
            "stream": true,
            "messages": [{"role": "user", "content": "delivery truth"}]
        }))
        .send()
        .await
        .unwrap()
}

async fn single_request_log(state: &StateStore) -> throttle::state::RequestLog {
    for _ in 0..200 {
        let rows = state.recent_requests_snapshot();
        if rows.len() == 1 {
            return rows.into_iter().next().unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "translated terminal did not publish exactly one request row: {:?}",
        state.recent_requests_snapshot()
    );
}

#[tokio::test]
async fn reverse_anthropic_to_openai_sse_clean_eof_preserves_delivery_truth() {
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post(|| async {
            Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(Body::from(format!(
                    "{REVERSE_ANTHROPIC_USAGE_SSE}{REVERSE_ANTHROPIC_STOP_SSE}"
                )))
                .unwrap()
        }),
    ))
    .await;
    let (proxy, state) = reverse_anthropic_stream_proxy(&upstream).await;

    let response = post_reverse_anthropic_stream(&proxy).await;
    assert_eq!(response.status(), 200);
    let translated = response.text().await.unwrap();
    assert!(translated.contains("chat.completion.chunk"));
    assert!(translated.contains("data: [DONE]"));

    let row = single_request_log(&state).await;
    assert_eq!(row.model, "claude-fable-5");
    assert_eq!((row.input_tokens, row.output_tokens), (2, 1));
    assert_eq!(
        row.delivered_output_tokens,
        Some(1),
        "clean EOF on both native and translated streams proves full delivery"
    );
}

#[tokio::test]
async fn reverse_anthropic_to_openai_sse_downstream_drop_keeps_delivery_unknown() {
    let release_provider_eof = Arc::new(Notify::new());
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let release_provider_eof = Arc::clone(&release_provider_eof);
            move || {
                let release_provider_eof = Arc::clone(&release_provider_eof);
                async move {
                    let body = Body::from_stream(async_stream::stream! {
                        yield Ok::<Bytes, std::io::Error>(Bytes::from(REVERSE_ANTHROPIC_USAGE_SSE));
                        // The test, rather than Hyper read-ahead or a timing
                        // sleep, owns the exact provider-terminal boundary.
                        release_provider_eof.notified().await;
                        yield Ok(Bytes::from(REVERSE_ANTHROPIC_STOP_SSE));
                    });
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(body)
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let (proxy, state, response_rx) =
        reverse_anthropic_stream_proxy_with_response_capture(&upstream).await;

    let placeholder = post_reverse_anthropic_stream(&proxy).await;
    assert_eq!(placeholder.status(), 204);
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), response_rx)
        .await
        .expect("final routed response capture timed out")
        .expect("final routed response sender dropped");
    assert_eq!(response.status(), 200);
    let mut body = response.into_body().into_data_stream();
    let mut translated = Vec::new();
    while !String::from_utf8_lossy(&translated).contains("\"finish_reason\":\"stop\"") {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(2), body.next())
            .await
            .expect("translated usage-bearing response chunk timed out")
            .expect("translated stream ended before provider usage was observed")
            .expect("translated response chunk remained readable");
        translated.extend_from_slice(&chunk);
    }
    // SseScanner defines the next body poll as acknowledgement. Dropping here
    // makes provider generation and downstream delivery genuinely diverge.
    drop(body);

    let row = single_request_log(&state).await;
    assert_eq!(row.model, "claude-fable-5");
    assert_eq!((row.input_tokens, row.output_tokens), (2, 1));
    assert_eq!(
        row.delivered_output_tokens, None,
        "provider-generated output before a downstream drop is not delivery"
    );
    release_provider_eof.notify_waiters();
}

#[tokio::test]
async fn reverse_anthropic_to_openai_sse_upstream_error_is_not_clean_delivery() {
    let release_provider_error = Arc::new(Notify::new());
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let release_provider_error = Arc::clone(&release_provider_error);
            move || {
                let release_provider_error = Arc::clone(&release_provider_error);
                async move {
                    let body = Body::from_stream(async_stream::stream! {
                        yield Ok::<Bytes, std::io::Error>(Bytes::from(REVERSE_ANTHROPIC_USAGE_SSE));
                        release_provider_error.notified().await;
                        yield Err(std::io::Error::other("injected provider body failure"));
                    });
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(body)
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let (proxy, state) = reverse_anthropic_stream_proxy(&upstream).await;

    let mut response = post_reverse_anthropic_stream(&proxy).await;
    assert_eq!(response.status(), 200);
    let mut translated = Vec::new();
    while !String::from_utf8_lossy(&translated).contains("\"finish_reason\":\"stop\"") {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(2), response.chunk())
            .await
            .expect("translated usage-bearing response chunk timed out")
            .expect("translated response chunk remained readable")
            .expect("translated stream ended before provider usage was observed");
        translated.extend_from_slice(&chunk);
    }
    release_provider_error.notify_one();
    let mut saw_body_error = false;
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(2), response.chunk())
            .await
            .expect("translated provider error timed out")
        {
            Ok(Some(chunk)) => translated.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) => {
                saw_body_error = true;
                break;
            }
        }
    }
    let translated = String::from_utf8_lossy(&translated);
    assert!(
        saw_body_error,
        "the translated live route swallowed the provider body error: {translated}"
    );
    assert!(translated.contains("\"finish_reason\":\"stop\""));
    assert!(
        !translated.contains("data: [DONE]"),
        "a provider body error emitted a synthetic clean terminal: {translated}"
    );

    let row = single_request_log(&state).await;
    assert_eq!(row.model, "claude-fable-5");
    assert_eq!((row.input_tokens, row.output_tokens), (2, 1));
    assert_eq!(
        row.delivered_output_tokens, None,
        "a translated upstream body error cannot certify clean delivery"
    );
}

#[tokio::test]
async fn self_loopback_openai_compat_passthrough_keeps_the_final_body_as_delivery_owner() {
    for fully_drain in [false, true] {
        let captures = Captures::default();
        let upstream = TestServer::start(Router::new().route(
            "/v1/chat/completions",
            post({
                let captures = captures.clone();
                move |req: Request| {
                    let captures = captures.clone();
                    async move {
                        capture(req, &captures).await;
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&json!({
                                    "id": "chatcmpl-self-loop",
                                    "object": "chat.completion",
                                    "model": "gpt-4o-mini",
                                    "choices": [{
                                        "index": 0,
                                        "finish_reason": "stop",
                                        "message": {
                                            "role": "assistant",
                                            "content": "one final OpenAI body"
                                        }
                                    }],
                                    "usage": {
                                        "prompt_tokens": 5,
                                        "completion_tokens": 4
                                    }
                                }))
                                .unwrap(),
                            ))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let (app, state, listener) = self_loopback_app(
            &upstream,
            account(
                "compat-self-loop",
                Provider::OpenAIApi,
                &upstream.url(),
                Some("gpt-4o-mini"),
                None,
            ),
        )
        .await;
        let (proxy, state, response_rx) = start_app_with_response_capture(app, state, listener);

        let placeholder = isolated_install_identity::managed_client()
            .post(format!("{}/v1/chat/completions", proxy.url()))
            .header("content-type", "application/json")
            .json(&json!({
                "model": "claude-fable-5",
                "messages": [{"role": "user", "content": "one pass"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(placeholder.status(), 204);
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), response_rx)
            .await
            .expect("final OpenAI response capture timed out")
            .expect("final OpenAI response sender dropped");
        assert_eq!(response.status(), 200);
        assert!(response.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("application/json"));
        let mut body = response.into_body().into_data_stream();
        let bytes = tokio::time::timeout(std::time::Duration::from_secs(2), body.next())
            .await
            .expect("final OpenAI body timed out")
            .expect("final OpenAI body ended before its data chunk")
            .expect("final OpenAI body failed");
        let returned: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(returned["id"], "chatcmpl-self-loop");
        assert_eq!(
            returned["choices"][0]["message"]["content"],
            "one final OpenAI body"
        );

        if fully_drain {
            let terminal = tokio::time::timeout(std::time::Duration::from_secs(2), body.next())
                .await
                .expect("final OpenAI EOF timed out");
            assert!(terminal.is_none(), "buffered OpenAI body emitted twice");
        } else {
            // The first poll yields bytes; only the next poll acknowledges
            // them. Dropping here must stay unknown at the real client edge.
            drop(body);
        }

        let upstream_request = captures.get(0);
        assert_eq!(upstream_request.uri, "/v1/chat/completions");
        assert_eq!(upstream_request.json()["model"], "gpt-4o-mini");
        let row = single_request_log(&state).await;
        assert_eq!((row.input_tokens, row.output_tokens), (5, 4));
        assert_eq!(
            row.delivered_output_tokens,
            fully_drain.then_some(4),
            "passthrough must settle only at the final client body boundary"
        );
        assert_eq!(captures.len(), 1);
    }
}

#[tokio::test]
async fn self_loopback_openai_client_to_chatgpt_composes_response_without_fabricating_delivery() {
    const CHATGPT_SSE: &str =
        "data: {\"message\":{\"content\":{\"parts\":[\"chatgpt live\"]},\"end_turn\":true}}\n\n\
data: [DONE]\n\n";

    let captures = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/conversation",
        post({
            let captures = captures.clone();
            move |req: Request| {
                let captures = captures.clone();
                async move {
                    capture(req, &captures).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(CHATGPT_SSE))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let (app, state, listener) = self_loopback_app(
        &upstream,
        account(
            "chatgpt-self-loop",
            Provider::OpenAI,
            &upstream.url(),
            None,
            Some("workspace-self-loop"),
        ),
    )
    .await;
    let proxy = TestServer::start_on(app, listener);

    let response = isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "claude-fable-5",
            "stream": true,
            "messages": [{"role": "user", "content": "compose both ways"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let translated = response.text().await.unwrap();
    assert!(translated.contains("chat.completion.chunk"));
    assert!(translated.contains("chatgpt live"));
    assert!(translated.contains("data: [DONE]"));
    assert!(
        !translated.contains("\"parts\"") && !translated.contains("event: message_start"),
        "the client received an intermediate wire shape: {translated}"
    );

    let upstream_request = captures.get(0);
    assert_eq!(upstream_request.uri, "/backend-api/conversation");
    assert_eq!(upstream_request.json()["action"], "next");
    assert_eq!(captures.len(), 1);
    let row = single_request_log(&state).await;
    assert_eq!(row.output_tokens, 0);
    assert_eq!(
        row.delivered_output_tokens, None,
        "synthetic intermediate zero usage became provider delivery evidence"
    );
}

#[tokio::test]
async fn self_loopback_early_prologues_translate_to_openai_exactly_once() {
    let captures = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let captures = captures.clone();
            move |req: Request| {
                let captures = captures.clone();
                async move {
                    capture(req, &captures).await;
                    axum::http::StatusCode::IM_A_TEAPOT
                }
            }
        }),
    ))
    .await;
    let (app, _state, listener) = self_loopback_app(
        &upstream,
        account(
            "unused-early-prologue",
            Provider::Anthropic,
            &upstream.url(),
            None,
            None,
        ),
    )
    .await;
    let proxy = TestServer::start_on(app, listener);

    let cases = [
        (
            "sentinel",
            json!({
                "model": "claude-fable-5",
                "messages": [{"role": "user", "content": "⟦throttle⟧ whoami"}]
            }),
            "this request carried no flow identity",
        ),
        (
            "classifier",
            json!({
                "model": "claude-fable-5",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a security monitor for autonomous AI coding agents."
                    },
                    {"role": "user", "content": "classify this action"}
                ]
            }),
            "<block>no</block>",
        ),
    ];

    for (case, request, expected_text) in cases {
        let response = isolated_install_identity::managed_client()
            .post(format!("{}/v1/chat/completions", proxy.url()))
            .header("content-type", "application/json")
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{case} early response status");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["object"], "chat.completion", "{case} wire shape");
        assert!(
            body["choices"][0]["message"]["content"]
                .as_str()
                .is_some_and(|text| text.contains(expected_text)),
            "{case} response was skipped or translated twice: {body}"
        );
        assert!(
            body.get("content").is_none(),
            "{case} leaked Anthropic wire"
        );
    }

    assert_eq!(
        captures.len(),
        0,
        "sentinel/classifier prologues must not dispatch upstream"
    );
}

// ===========================================================================
// Combo 5: Codex client -> Codex account  ==>  forward_codex (byte-transparent)
// ===========================================================================
//
// The Codex lane is exercised end-to-end in tests/characterization_codex.rs
// (7 tests). This test re-pins the DISPATCH property specific to the wire
// matrix: the /backend-api/codex/responses route forwards request AND response
// bytes with NO translation, so the byte-transparent branch is provably a
// distinct combo from the Anthropic-dialect bridge above.

const CODEX_SSE: &str = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_x\",\"usage\":{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}\n\n";

#[tokio::test]
async fn combo5_codex_to_codex_is_byte_transparent_no_translation() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(CODEX_SSE))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "codex/native",
        Provider::OpenAI,
        &upstream.url(),
        None,
        Some("workspace-123"),
    )];
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    // A non-canonical Responses body with extra field + query — must forward
    // byte-for-byte, unlike every translating bridge above.
    let raw =
        br#"{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":"hi"}],"z":1}"#;
    let resp = isolated_install_identity::managed_client()
        .post(format!(
            "{}/backend-api/codex/responses?store=false",
            proxy.url()
        ))
        .header("content-type", "application/json")
        .body(raw.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // REQUEST direction: bytes + path + query preserved, no /v1/* rewrite.
    let up = caps.get(0);
    assert_eq!(up.uri, "/backend-api/codex/responses?store=false");
    assert_eq!(
        up.body.as_ref(),
        raw.as_slice(),
        "Codex request body forwarded byte-for-byte (no translation)"
    );

    // RESPONSE direction: SSE bytes returned verbatim.
    let returned = resp.bytes().await.unwrap();
    assert_eq!(
        returned.as_ref(),
        CODEX_SSE.as_bytes(),
        "Codex response streamed through unchanged"
    );
    assert_eq!(caps.len(), 1);
}

// ===========================================================================
// Cap behavior: the non-streaming buffer cap is generous (>> normal payloads),
// so a ~1MiB passthrough body round-trips intact and is not truncated.
// ===========================================================================
//
// The hard limit is 64 MiB (tap_usage buffer at proxy.rs and read_json_body in
// translate/mod.rs both use `to_bytes(body, 64 * 1024 * 1024)`; request bodies
// use MAX_REQUEST_BODY = 100 MiB). Driving a body to the exact 64 MiB boundary
// would require a 64 MiB allocation per direction and is impractical in a unit
// test; this pins the observable property that normal large bodies are buffered
// whole (the cap does not clip at some small value).

#[tokio::test]
async fn large_under_cap_passthrough_body_round_trips_intact() {
    let caps = Captures::default();
    // ~1 MiB of text inside a valid Anthropic response.
    let big_text = "x".repeat(1024 * 1024);
    let big_text_up = big_text.clone();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                let big = big_text_up.clone();
                async move {
                    capture(req, &caps).await;
                    axum::Json(json!({
                        "id": "msg_big",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-fable-5",
                        "content": [{"type": "text", "text": big}],
                        "usage": {"input_tokens": 1, "output_tokens": 1}
                    }))
                    .into_response()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let (app, _, _) =
        create_app_with_state(cfg(accounts, upstream.url()), StateStore::new_empty(), None)
            .unwrap();
    let proxy = TestServer::start(app).await;

    let resp = post_messages(
        &proxy,
        json!({"model": "claude-fable-5", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["content"][0]["text"].as_str().unwrap().len(),
        1024 * 1024,
        "a ~1MiB body is buffered whole and returned untruncated"
    );
}

// ===========================================================================
// Fast mode (D3): the operator toggle must reach the WIRE — body `speed:"fast"`
// plus the `fast-mode-2026-02-01` beta merged into the client's own header —
// on fast-capable models, and must stay entirely off count_tokens probes and
// non-fast-capable models. This is the end-to-end proof the unit tests of the
// injection helpers cannot give (the "green gates hiding unwired code" class):
// deleting the serve-loop plumb or the merge_beta_flag call fails HERE.
// ===========================================================================

fn anthropic_json_response(model: &str) -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "id": "msg_fast_ok",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 3, "output_tokens": 2}
            }))
            .unwrap(),
        ))
        .unwrap()
}

fn beta_flags(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    headers
        .get("anthropic-beta")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').map(|b| b.trim().to_owned()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn fast_mode_toggle_reaches_the_wire_with_body_speed_and_merged_beta() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    anthropic_json_response("claude-opus-5")
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let state = StateStore::new_empty();
    state.set_override(None, "speed", "fast").unwrap();
    let (app, _, _) = create_app_with_state(cfg(accounts, upstream.url()), state, None).unwrap();
    let proxy = TestServer::start(app).await;

    // Fast-capable model: the outgoing body carries speed:"fast" and the
    // fast beta is MERGED into the client's existing anthropic-beta header.
    let resp = post_messages(
        &proxy,
        json!({"model": "claude-opus-5", "max_tokens": 16,
               "messages": [{"role": "user", "content": "hi"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let up = caps.get(0);
    assert_eq!(
        up.json()["speed"],
        "fast",
        "fast toggle must inject body speed on claude-opus-5"
    );
    let flags = beta_flags(&up.headers);
    assert!(
        flags.iter().any(|b| b == "fast-mode-2026-02-01"),
        "fast beta must be merged into anthropic-beta, got {flags:?}"
    );
    assert!(
        flags.iter().any(|b| b == "oauth-2025-04-20"),
        "client's own beta flags must survive the merge, got {flags:?}"
    );

    // Non-fast-capable model: no speed, no fast beta.
    let resp = post_messages(
        &proxy,
        json!({"model": "claude-sonnet-4-6", "max_tokens": 16,
               "messages": [{"role": "user", "content": "hi"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let up = caps.get(1);
    assert!(
        up.json().get("speed").is_none(),
        "sonnet-4-6 must never carry an injected speed"
    );
    assert!(
        !beta_flags(&up.headers)
            .iter()
            .any(|b| b == "fast-mode-2026-02-01"),
        "sonnet-4-6 must not advertise the fast beta"
    );
    assert_eq!(caps.len(), 2);
}

#[tokio::test]
async fn fast_mode_toggle_never_touches_count_tokens_probes() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages/count_tokens",
        post({
            let caps = caps.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    capture(req, &caps).await;
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({"input_tokens": 7})).unwrap(),
                        ))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let state = StateStore::new_empty();
    state.set_override(None, "speed", "fast").unwrap();
    let (app, _, _) = create_app_with_state(cfg(accounts, upstream.url()), state, None).unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages/count_tokens", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .json(&json!({"model": "claude-opus-5",
                      "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let up = caps.get(0);
    assert_eq!(up.uri, "/v1/messages/count_tokens");
    assert!(
        up.json().get("speed").is_none(),
        "count_tokens must never carry an injected speed (the endpoint rejects unknown params)"
    );
    assert!(
        !beta_flags(&up.headers)
            .iter()
            .any(|b| b == "fast-mode-2026-02-01"),
        "count_tokens must not advertise the fast beta"
    );
}

// ===========================================================================
// Fast-mode 400 self-heal: the capability table is PERMISSIVE for models it
// does not recognize, so `/throttle fast on` stamps speed onto future models.
// If the upstream rejects the parameter, the proxy must strip speed + the
// fast beta and retry once instead of hard-failing 100% of that model's
// traffic behind a standing operator toggle (agents-never-stop).
// ===========================================================================

#[tokio::test]
async fn fast_mode_400_self_heals_by_stripping_speed_and_retrying() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let caps = Captures::default();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post({
            let caps = caps.clone();
            let hits = hits.clone();
            move |req: Request| {
                let caps = caps.clone();
                let hits = hits.clone();
                async move {
                    capture(req, &caps).await;
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        // First attempt: the upstream rejects the speed param.
                        Response::builder()
                            .status(400)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&json!({
                                    "type": "error",
                                    "error": {
                                        "type": "invalid_request_error",
                                        "message": "speed: Extra inputs are not permitted"
                                    }
                                }))
                                .unwrap(),
                            ))
                            .unwrap()
                    } else {
                        anthropic_json_response("claude-sonnet-6")
                    }
                }
            }
        }),
    ))
    .await;
    let accounts = vec![account(
        "anthropic-1",
        Provider::Anthropic,
        &upstream.url(),
        None,
        None,
    )];
    let state = StateStore::new_empty();
    state.set_override(None, "speed", "fast").unwrap();
    let (app, _, _) = create_app_with_state(cfg(accounts, upstream.url()), state, None).unwrap();
    let proxy = TestServer::start(app).await;

    // claude-sonnet-6 matches no capability row => permissive => speed is
    // injected — and this upstream hard-rejects it.
    let resp = post_messages(
        &proxy,
        json!({"model": "claude-sonnet-6", "max_tokens": 16,
               "messages": [{"role": "user", "content": "hi"}]}),
    )
    .await;
    assert_eq!(
        resp.status(),
        200,
        "the speed 400 must self-heal, not surface to the client"
    );
    assert_eq!(caps.len(), 2, "exactly one strip-and-retry");
    let first = caps.get(0);
    assert_eq!(first.json()["speed"], "fast", "first attempt carried speed");
    assert!(beta_flags(&first.headers)
        .iter()
        .any(|b| b == "fast-mode-2026-02-01"));
    let second = caps.get(1);
    assert!(
        second.json().get("speed").is_none(),
        "retry must strip the body speed"
    );
    assert!(
        !beta_flags(&second.headers)
            .iter()
            .any(|b| b == "fast-mode-2026-02-01"),
        "retry must strip the fast beta"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["content"][0]["text"], "ok");
}
