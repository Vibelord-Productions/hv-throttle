//! Characterization for the THIRD ingress `openai_compat_handler` (Phase 5,
//! Task 4). Two distinct topologies keyed on what `anthropic_base_url` points at:
//!
//!   (a) SELF-LOOPBACK — `anthropic_base_url` == the proxy's OWN bound listener
//!       authority. TODAY the handler POSTs to `{own}/v1/messages` with a private
//!       reqwest client, re-entering our OWN listener over localhost: a wasteful
//!       SECOND HTTP hop that double-schedules one upstream request (TWO internal
//!       traces hitting the own listener for ONE upstream-to-real-provider hop).
//!       After the Task-4 fold, the self-loopback collapses to ONE in-process
//!       pass through `run_pipeline`/`WireBridge`, so the own listener sees ONE
//!       request, not two. The upstream-to-real-provider count is UNCHANGED (1).
//!       This fixture — NOT combo 4 — is the 2->1 trace-count proof (combo 4 uses
//!       an EXTERNAL mock and structurally cannot exhibit the loopback).
//!
//!   (b) EXTERNAL passthrough — `anthropic_base_url` == an external
//!       Anthropic-compatible endpoint (combo-4 topology). This is a deliberate
//!       "bring-your-own-Anthropic-endpoint" feature and MUST stay byte-identical
//!       through the private reqwest client: same POST to `{base}/v1/messages`,
//!       same `x-throttle-compat`/`anthropic-version`/`anthropic-beta` header set,
//!       same raw upstream-status passthrough. The fold does NOT touch it.
//!
//! Self-contained: each tests/ file is its own crate, so the harness shape is
//! duplicated from tests/wire_dispatch_characterization.rs.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::state::StateStore;

// ---------------------------------------------------------------------------
// Test server + capture harness (mirrors tests/wire_dispatch_characterization.rs)
// ---------------------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tx = serve_on(app, listener);
        Self {
            addr,
            _shutdown_tx: tx,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// Serve `app` on an ALREADY-bound listener, returning the shutdown handle. Used
/// by the self-loopback topology, which must know the bound port BEFORE building
/// the app (so `anthropic_base_url` can point at the proxy's own authority).
fn serve_on(app: Router, listener: TcpListener) -> tokio::sync::oneshot::Sender<()> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                rx.await.ok();
            })
            .await
            .ok();
    });
    tx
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

// ---------------------------------------------------------------------------
// Config / account fixtures
// ---------------------------------------------------------------------------

const TOKEN: &str = "compat-ingress-token";

fn oauth_cred(token: &str) -> Credential {
    Credential::Oauth(OAuthCredential {
        email: None,
        access_token: token.into(),
        refresh_token: "compat-refresh".into(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

fn anthropic_account(name: &str, upstream: &str) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(oauth_cred(TOKEN)),
        broker_lease: None,
        upstream_url: Some(upstream.to_owned()),
        model: None,
    }
}

fn cfg(accounts: Vec<AccountConfig>, server_upstream: String, host: String, port: u16) -> Config {
    Config {
        server: ServerConfig {
            upstream_url: server_upstream,
            host,
            port,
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

fn openai_chat_body() -> Value {
    json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "hey"}
        ]
    })
}

/// A mock Anthropic-Messages upstream that captures every `/v1/messages` hit and
/// returns a fixed Anthropic-shaped response.
async fn anthropic_mock(caps: Captures) -> TestServer {
    TestServer::start(Router::new().route(
        "/v1/messages",
        post(move |req: Request| {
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
        }),
    ))
    .await
}

// ===========================================================================
// (a) SELF-LOOPBACK — the 2->1 internal-trace collapse (Task 4's real proof)
// ===========================================================================

#[tokio::test]
async fn self_loopback_compat_collapses_double_schedule_to_one_pass() {
    // Real upstream provider (mock Anthropic Messages). It must be hit EXACTLY
    // once both before and after the fold (upstream-to-real-provider count == 1).
    let upstream_caps = Captures::default();
    let upstream = anthropic_mock(upstream_caps.clone()).await;

    // Pre-bind the proxy's OWN listener so we know its authority BEFORE building
    // the app — this is what makes anthropic_base_url a genuine self-loopback.
    let own_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own_addr = own_listener.local_addr().unwrap();
    let own_port = own_addr.port();

    // Config: one Anthropic account -> the mock upstream; server authority pinned
    // to the pre-bound port; anthropic_base_url -> the proxy's OWN authority.
    let config = cfg(
        vec![anthropic_account("anthropic-1", &upstream.url())],
        upstream.url(),
        "127.0.0.1".into(),
        own_port,
    );
    let self_url = format!("http://127.0.0.1:{own_port}");
    let (app, _, _) =
        create_app_with_state(config, StateStore::new_empty(), Some(self_url)).unwrap();

    // Count every HTTP request that reaches the proxy's OWN listener. Today the
    // loopback POST to {own}/v1/messages makes this 2 (chat/completions + the
    // re-entered /v1/messages); after the fold it is 1 (chat/completions only).
    let own_hits = Arc::new(AtomicUsize::new(0));
    let counted_app = {
        let own_hits = own_hits.clone();
        app.layer(axum::middleware::from_fn(
            move |req: Request, next: axum::middleware::Next| {
                let own_hits = own_hits.clone();
                async move {
                    own_hits.fetch_add(1, Ordering::SeqCst);
                    next.run(req).await
                }
            },
        ))
    };
    let _proxy = serve_on(counted_app, own_listener);

    let resp = isolated_install_identity::managed_client()
        .post(format!("http://{own_addr}/v1/chat/completions"))
        .header("content-type", "application/json")
        .json(&openai_chat_body())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Client sees an OpenAI-shaped chat.completion translated from the Anthropic
    // upstream — correctness preserved through the fold.
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "anthropic says hi"
    );

    // Upstream-to-real-provider trace count is 1 (unchanged by the fold).
    assert_eq!(
        upstream_caps.len(),
        1,
        "real Anthropic upstream must be hit exactly once"
    );

    // THE 2->1 PROOF: after the fold the self-loopback is a single in-process
    // pass, so the own listener sees ONLY the client's chat/completions request.
    // Before the fold this is 2 (the extra localhost /v1/messages re-entry).
    assert_eq!(
        own_hits.load(Ordering::SeqCst),
        1,
        "self-loopback must collapse to ONE in-process pass (no localhost re-entry)"
    );
}

// VIBE-3916: the compatibility ingress refuses a caller with no accepted
// credential before its in-process re-entry, which presents the pool's
// managed token: a token-less `/v1/chat/completions` must never ride that
// token into a served request. Refused 401, the upstream never hit.
#[tokio::test]
async fn a_tokenless_compat_request_is_refused_before_the_self_loopback_reentry() {
    let upstream_caps = Captures::default();
    let upstream = anthropic_mock(upstream_caps.clone()).await;
    let own_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own_addr = own_listener.local_addr().unwrap();
    let own_port = own_addr.port();
    let config = cfg(
        vec![anthropic_account("anthropic-1", &upstream.url())],
        upstream.url(),
        "127.0.0.1".into(),
        own_port,
    );
    assert!(config.server.remote_key.is_none());
    let self_url = format!("http://127.0.0.1:{own_port}");
    let (app, _, _) =
        create_app_with_state(config, StateStore::new_empty(), Some(self_url)).unwrap();
    let _proxy = serve_on(app, own_listener);

    for (case, key) in [
        ("no credential", None),
        ("an unknown key", Some("not-a-token")),
    ] {
        let mut request = reqwest::Client::new()
            .post(format!("http://{own_addr}/v1/chat/completions"))
            .header("content-type", "application/json")
            .json(&openai_chat_body());
        if let Some(key) = key {
            request = request.bearer_auth(key);
        }
        let resp = request.send().await.unwrap();
        assert_eq!(
            resp.status(),
            401,
            "OBSERVED {} for a compatibility request with {case}; EXPECTED 401",
            resp.status()
        );
    }
    assert_eq!(
        upstream_caps.len(),
        0,
        "a refused compatibility request must never reach the upstream"
    );
}

// ===========================================================================
// (b) EXTERNAL passthrough — combo-4 topology stays BYTE-IDENTICAL (preserved)
// ===========================================================================

#[tokio::test]
async fn external_compat_passthrough_stamps_headers_single_hop() {
    let caps = Captures::default();
    let upstream = anthropic_mock(caps.clone()).await;
    // Standard harness: port 0 (unknown) so anthropic_base_url = the EXTERNAL
    // mock authority never matches the own listener -> external path preserved.
    let config = cfg(
        vec![anthropic_account("anthropic-1", &upstream.url())],
        upstream.url(),
        "127.0.0.1".into(),
        0,
    );
    let (app, _, _) =
        create_app_with_state(config, StateStore::new_empty(), Some(upstream.url())).unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&openai_chat_body())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Exactly one hop to {base}/v1/messages, with the hard-coded compat header set.
    assert_eq!(caps.len(), 1, "external passthrough is a single hop");
    let up = caps.get(0);
    assert_eq!(up.uri, "/v1/messages");
    // REQUEST direction: translate_to_anthropic fired (system role folded into
    // `system`, user turn preserved) — byte-identical to combo 4.
    let jbody = up.json();
    assert_eq!(jbody["system"], "sys");
    assert_eq!(jbody["messages"][0]["role"], "user");
    assert_eq!(jbody["messages"][0]["content"], "hey");
    assert_eq!(up.headers.get("x-throttle-compat").unwrap(), "openai");
    assert_eq!(up.headers.get("anthropic-version").unwrap(), "2023-06-01");
    assert_eq!(
        up.headers.get("anthropic-beta").unwrap(),
        "claude-code-20250219,oauth-2025-04-20"
    );
    // No remote_key configured -> no x-api-key stamped (conditional header).
    assert!(up.headers.get("x-api-key").is_none());

    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "anthropic says hi"
    );
}

#[tokio::test]
async fn external_compat_passthrough_raw_status_error() {
    // Upstream returns a raw 429; the external passthrough must relay the raw
    // status + body verbatim (NOT translate it through the pool's 429 shaping).
    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post(|| async {
            Response::builder()
                .status(429)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({
                        "type": "error",
                        "error": {"type": "overloaded_error", "message": "slow down"}
                    }))
                    .unwrap(),
                ))
                .unwrap()
        }),
    ))
    .await;
    let config = cfg(
        vec![anthropic_account("anthropic-1", &upstream.url())],
        upstream.url(),
        "127.0.0.1".into(),
        0,
    );
    let (app, _, _) =
        create_app_with_state(config, StateStore::new_empty(), Some(upstream.url())).unwrap();
    let proxy = TestServer::start(app).await;

    let resp = isolated_install_identity::managed_client()
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&openai_chat_body())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429, "raw upstream status is passed through");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "overloaded_error");
}
