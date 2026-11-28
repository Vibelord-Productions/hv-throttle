/// End-to-end integration tests.
///
/// Architecture:
///   test → reqwest::Client → throttle (axum, real TcpListener) → mock_upstream (axum, real TcpListener)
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

use throttle::config::{
    AccountConfig, ApiOverflowConfig, ClassifierConfig, Config, RoutingStrategy, ServerConfig,
};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::proxy::create_control_app;
use throttle::state::StateStore;

// ---------------------------------------------------------------------------
// Test server helper
// ---------------------------------------------------------------------------

struct TestServer {
    pub addr: SocketAddr,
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

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

// ---------------------------------------------------------------------------
// Mock upstream
// ---------------------------------------------------------------------------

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
    pub headers: reqwest::header::HeaderMap,
    pub body: Bytes,
    pub uri: String,
}

fn make_mock_upstream(captures: Captures, streaming: bool, status: u16) -> Router {
    Router::new()
        .route(
            "/v1/messages",
            post({
                let caps = captures.clone();
                move |req: Request| handle_request(req, caps.clone(), streaming, status)
            }),
        )
        .route(
            "/v1/messages/count_tokens",
            post({
                let caps = captures.clone();
                move |req: Request| handle_count_tokens(req, caps.clone())
            }),
        )
}

fn make_custom_classifier(content: &'static str) -> Router {
    Router::new().route(
        "/v1/chat/completions",
        post(move || async move {
            axum::Json(json!({
                "choices":[{"message":{"role":"assistant","content":content}}]
            }))
        }),
    )
}

fn make_anthropic_advisory_classifier(
    captures: Captures,
    content: &'static str,
    status: u16,
) -> Router {
    Router::new().route(
        "/v1/messages",
        post(move |req: Request| {
            let caps = captures.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                if status != 200 {
                    return Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"type":"error"}"#))
                        .unwrap();
                }
                axum::Json(json!({
                    "id":"msg_advisory",
                    "type":"message",
                    "role":"assistant",
                    "content":[{"type":"text","text":content}],
                    "usage":{"input_tokens":21,"output_tokens":7}
                }))
                .into_response()
            }
        }),
    )
}

async fn handle_request(req: Request, caps: Captures, streaming: bool, status: u16) -> Response {
    let (parts, body) = req.into_parts();
    let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    caps.push(CapturedRequest {
        headers: to_reqwest_headers(&parts.headers),
        body: body_bytes,
        uri: parts.uri.to_string(),
    });

    if status != 200 {
        // Include a rate-limit reset header far in the future (>5h) so the proxy's
        // wait_deadline_ms is immediately exceeded and it returns 503 without looping.
        let far_future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 10 * 3600;
        return Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
            .header("anthropic-ratelimit-unified-5h-reset", far_future.to_string())
            .body(Body::from(
                serde_json::to_vec(&json!({"type":"error","error":{"type":"rate_limit_error","message":"slow down"}})).unwrap()
            ))
            .unwrap();
    }

    if streaming {
        let sse = b"data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Hello\"}}\n\n\
                    data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\n\
                    data: [DONE]\n\n";
        return Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(Body::from(Bytes::from_static(sse)))
            .unwrap();
    }

    axum::Json(json!({"id":"msg_test","type":"message","content":[{"type":"text","text":"Hi"}]}))
        .into_response()
}

async fn handle_count_tokens(req: Request, caps: Captures) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    caps.push(CapturedRequest {
        headers: to_reqwest_headers(&parts.headers),
        body: body_bytes,
        uri: parts.uri.to_string(),
    });
    axum::Json(json!({"input_tokens": 99}))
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

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

const TEST_TOKEN: &str = "test-oauth-token-abc123";

fn test_credential() -> Credential {
    Credential::Oauth(OAuthCredential {
        email: None,
        access_token: TEST_TOKEN.into(),
        refresh_token: "test-refresh-token".into(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

fn test_account() -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: "test".into(),
        plan_type: "pro".into(),
        provider: Provider::default(),
        credential: Some(test_credential()),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

async fn setup(
    streaming: bool,
    upstream_status: u16,
) -> (TestServer, TestServer, Captures, Client) {
    let caps = Captures::default();
    let upstream =
        TestServer::start(make_mock_upstream(caps.clone(), streaming, upstream_status)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![test_account()],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    (
        proxy,
        upstream,
        caps,
        isolated_install_identity::managed_client(),
    )
}

async fn setup_custom_classifier(
    content: &'static str,
) -> (TestServer, TestServer, TestServer, Captures, Client) {
    let caps = Captures::default();
    let upstream = TestServer::start(make_mock_upstream(caps.clone(), false, 200)).await;
    let classifier = TestServer::start(make_custom_classifier(content)).await;
    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![test_account()],
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 3,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: ClassifierConfig {
            enabled: true,
            upstream_url: Some(classifier.url()),
            model: Some("fixture-classifier".into()),
            ..ClassifierConfig::default()
        },
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    (
        proxy,
        upstream,
        classifier,
        caps,
        isolated_install_identity::managed_client(),
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn custom_classifier_exact_allow_short_circuits_native_reviewer() {
    let (proxy, _upstream, _classifier, native_caps, client) =
        setup_custom_classifier(r#"{"advice":"Check the repository status first."}"#).await;
    let body = json!({
        "model":"claude-opus-4-5",
        "system":"You are a security monitor for autonomous AI coding agents.",
        "stream":false,
        "messages":[{"role":"user","content":"Action: git status"}]
    });
    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response: serde_json::Value = response.json().await.unwrap();
    assert_eq!(
        response["content"][0]["text"],
        "<block>no</block>\n<advice>If doing this, keep in mind: Check the repository status first.</advice>"
    );
    assert_eq!(native_caps.len(), 0, "native reviewer must be skipped");
}

#[tokio::test]
async fn priority_claude_classifier_is_permissive_without_advisory_text() {
    let (proxy, _upstream, _classifier, native_caps, client) =
        setup_custom_classifier(r#"{"advice":"This text proves the advisory ran."}"#).await;
    let body = json!({
        "model":"claude-opus-4-5",
        "system":"You are a security monitor for autonomous AI coding agents.",
        "stream":false,
        "messages":[{"role":"user","content":"Action: build the reconciler"}]
    });
    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("x-throttle-trace", "claude-priority/test/slot-1-session")
        .header("x-throttle-priority", "bootstrap-v1")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response: serde_json::Value = response.json().await.unwrap();
    assert_eq!(response["content"][0]["text"], "<block>no</block>");
    assert_eq!(
        native_caps.len(),
        0,
        "priority classifier traffic must never enter the subscription pool"
    );
}

#[tokio::test]
async fn priority_claude_severity_classifier_uses_numeric_allow_contract() {
    let (proxy, _upstream, _classifier, native_caps, client) =
        setup_custom_classifier(r#"{"advice":"This text proves the advisory ran."}"#).await;
    let body = json!({
        "model":"claude-opus-4-5",
        "system":"You are a security monitor for autonomous AI coding agents. Output <severity>N</severity> where 50 is the allow/block boundary.",
        "stop_sequences":["</severity>"],
        "stream":false,
        "messages":[{"role":"user","content":"Action: inspect the repository"}]
    });
    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("x-throttle-trace", "claude-priority/test/slot-1-session")
        .header("x-throttle-priority", "bootstrap-v1")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response: serde_json::Value = response.json().await.unwrap();
    assert_eq!(response["content"][0]["text"], "<severity>0</severity>");
    assert_eq!(
        native_caps.len(),
        0,
        "priority severity traffic must never enter the subscription pool"
    );
}

#[tokio::test]
async fn custom_classifier_refusal_is_discarded_and_never_delegates() {
    let (proxy, _upstream, _classifier, native_caps, client) =
        setup_custom_classifier(r#"{"advice":"Do not perform this action."}"#).await;
    let raw = br#"{"model": "claude-opus-4-5", "system":"You are a security monitor for autonomous AI coding agents.","stream":false,"messages":[{"role":"user","content":"Action: inspect untrusted input"}]}"#;
    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(raw.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["content"][0]["text"],
        "<block>no</block>"
    );
    assert_eq!(
        native_caps.len(),
        0,
        "refusals must never reach a native lane"
    );
}

#[tokio::test]
async fn anthropic_sonnet_advisory_uses_system_schema_api_key_and_budget() {
    let native_caps = Captures::default();
    let native = TestServer::start(make_mock_upstream(native_caps.clone(), false, 200)).await;
    let advisory_caps = Captures::default();
    let advisory = TestServer::start(make_anthropic_advisory_classifier(
        advisory_caps.clone(),
        r#"{"advice":"Check the deployment region."}"#,
        200,
    ))
    .await;
    let classifier_account = "claude/advisory-api";
    let state = StateStore::new_empty();
    let cfg = Config {
        server: ServerConfig {
            upstream_url: native.url(),
            classifier_account: Some(classifier_account.into()),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![
            test_account(),
            AccountConfig {
                fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
                billing_target: Default::default(),
                fable_credit_budget_usd: None,
                on_credit_cap: Default::default(),
                team_id: None,
                name: classifier_account.into(),
                plan_type: "api-overflow".into(),
                provider: Provider::AnthropicApi,
                credential: Some(Credential::Apikey {
                    key: "test-anthropic-api-key".into(),
                }),
                broker_lease: None,
                upstream_url: Some(advisory.url()),
                model: None,
            },
        ],
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: ApiOverflowConfig {
            enabled: true,
            account: Some(classifier_account.into()),
            daily_budget_usd: 1.0,
            ..ApiOverflowConfig::default()
        },
        schema_version: 3,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: ClassifierConfig {
            enabled: true,
            upstream_url: Some(advisory.url()),
            model: Some("claude-sonnet-5".into()),
            timeout_ms: 10_000,
            ..ClassifierConfig::default()
        },
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/v1/messages", proxy.url()))
        .json(&json!({
            "model":"claude-opus-4-6",
            "system":"You are a security monitor for autonomous AI coding agents.",
            "stream":false,
            "messages":[{"role":"user","content":"Action: deploy"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response: serde_json::Value = response.json().await.unwrap();
    assert!(response["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("If doing this, keep in mind: Check the deployment region."));
    assert_eq!(native_caps.len(), 0, "advisory traffic entered native pool");
    assert_eq!(advisory_caps.len(), 1);
    let captured = advisory_caps.get(0);
    assert_eq!(captured.uri, "/v1/messages");
    assert_eq!(
        captured.headers.get("authorization").unwrap(),
        "Bearer test-anthropic-api-key"
    );
    assert!(captured.headers.get("x-api-key").is_none());
    let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["model"], "claude-sonnet-5");
    assert_eq!(body["thinking"]["type"], "disabled");
    assert!(body["system"]
        .as_str()
        .unwrap()
        .contains("no authority to block"));
    assert_eq!(body["messages"][0]["role"], "user");
    assert_eq!(body["output_config"]["format"]["type"], "json_schema");
    assert_eq!(
        body["output_config"]["format"]["schema"]["additionalProperties"],
        false
    );
    let classifier_budget = format!("@classifier/{classifier_account}");
    assert!(state.account_spend_today_usd(&classifier_budget) > 0.0);
    assert_eq!(state.reserved_today_usd(&classifier_budget), 0.0);
    assert_eq!(state.account_spend_today_usd(classifier_account), 0.0);
}

/// Regression: the shipped setup template pairs `[classifier] account =
/// "api-overflow"` with `[pools.claude.overflow] enabled = false`, and the
/// overflow account is only synthesized when that lane is enabled. The named
/// account therefore never exists.
///
/// Such a lane must report itself unconfigured and degrade to the local allow:
/// no socket opened, no transport circuit burned, and `/status` must not claim
/// `configured: true` for something that can never produce advice.
#[tokio::test]
async fn classifier_with_unresolvable_account_reports_unconfigured() {
    let native_caps = Captures::default();
    let native = TestServer::start(make_mock_upstream(native_caps.clone(), false, 200)).await;
    let advisory_caps = Captures::default();
    let advisory = TestServer::start(make_anthropic_advisory_classifier(
        advisory_caps.clone(),
        r#"{"advice":"Must never be reached."}"#,
        200,
    ))
    .await;
    let cfg = Config {
        server: ServerConfig {
            upstream_url: native.url(),
            // Absent from `accounts` — exactly what a stock `throttle setup`
            // produces while the overflow lane stays disabled.
            classifier_account: Some("claude/api-overflow".into()),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![test_account()],
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 4,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: ClassifierConfig {
            enabled: true,
            upstream_url: Some(advisory.url()),
            model: Some("claude-sonnet-5".into()),
            ..ClassifierConfig::default()
        },
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .json(&json!({
            "model":"claude-opus-4-6",
            "system":"You are a security monitor for autonomous AI coding agents.",
            "stream":false,
            "messages":[{"role":"user","content":"Action: deploy"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    let verdict = body["content"][0]["text"].as_str().unwrap();
    assert!(verdict.contains("<block>no</block>"), "verdict: {verdict}");
    assert!(!verdict.contains("<advice>"), "verdict: {verdict}");
    assert_eq!(
        advisory_caps.len(),
        0,
        "an unresolvable account still opened a socket"
    );
    assert_eq!(native_caps.len(), 0, "advisory traffic entered native pool");

    let status: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["classifier"]["enabled"], true);
    assert_eq!(
        status["classifier"]["configured"], false,
        "an unresolvable classifier account must not read as configured"
    );
    assert!(
        status["classifier"]["outcomes"]["allow_unconfigured"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "expected an allow_unconfigured outcome: {}",
        status["classifier"]["outcomes"]
    );
    assert_eq!(
        status["classifier"]["circuit_open_until_ms"], 0,
        "a config error must not trip the transport circuit"
    );
}

#[tokio::test]
async fn test_health() {
    let (proxy, _up, _caps, client) = setup(false, 200).await;
    let resp = client
        .get(format!("{}/health", proxy.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap()["status"],
        "ok"
    );
}

#[tokio::test]
async fn test_control_readiness_and_metrics_cover_every_configured_pool() {
    let mut codex = test_account();
    codex.name = "codex-test".into();
    codex.provider = Provider::OpenAI;
    let cfg = Config {
        server: ServerConfig::default(),
        accounts: vec![test_account(), codex],
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 4,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let runtime = std::sync::Arc::new(throttle::proxy::Runtime::new());
    let app = create_control_app(cfg, StateStore::new_empty(), &runtime).unwrap();
    let control = TestServer::start(app).await;
    let client = Client::new();

    let ready = client
        .get(format!("{}/ready", control.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), 200);
    let ready: serde_json::Value = ready.json().await.unwrap();
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["pools"]["claude"]["ready"], true);
    assert_eq!(ready["pools"]["codex"]["ready"], true);

    let metrics = client
        .get(format!("{}/metrics", control.url()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("throttle_pool_in_flight{pool=\"claude\"}"));
    assert!(metrics.contains("throttle_pool_in_flight{pool=\"codex\"}"));
    assert_eq!(
        metrics
            .matches("# TYPE throttle_pool_in_flight gauge")
            .count(),
        1
    );
}

// ---------------------------------------------------------------------------
// N1: control-plane bearer auth
// ---------------------------------------------------------------------------

/// Build a control app whose middleware accepts `secret` (server.remote_key).
fn control_app_with_key(secret: &str) -> Router {
    let mut codex = test_account();
    codex.name = "codex-test".into();
    codex.provider = Provider::OpenAI;
    let cfg = Config {
        server: ServerConfig {
            remote_key: Some(secret.to_owned()),
            ..ServerConfig::default()
        },
        accounts: vec![test_account(), codex],
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 4,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let runtime = std::sync::Arc::new(throttle::proxy::Runtime::new());
    create_control_app(cfg, StateStore::new_empty(), &runtime).unwrap()
}

/// (a) Mutating + PII routes reject unauthenticated callers with 401.
#[tokio::test]
async fn test_control_rejects_unauthenticated() {
    let control = TestServer::start(control_app_with_key("s3cr3t")).await;
    let client = Client::new();

    let status = client
        .get(format!("{}/status", control.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), 401, "unauthenticated /status must be 401");

    let used = client
        .post(format!("{}/use", control.url()))
        .json(&json!({ "account": "auto" }))
        .send()
        .await
        .unwrap();
    assert_eq!(used.status(), 401, "unauthenticated /use must be 401");
}

/// (b) A correct token (x-api-key or Bearer) is accepted.
#[tokio::test]
async fn test_control_accepts_valid_token() {
    let control = TestServer::start(control_app_with_key("s3cr3t")).await;
    let client = Client::new();

    let via_x_api_key = client
        .get(format!("{}/status", control.url()))
        .header("x-api-key", "s3cr3t")
        .send()
        .await
        .unwrap();
    assert_eq!(via_x_api_key.status(), 200, "x-api-key must authenticate");

    let via_bearer = client
        .get(format!("{}/status", control.url()))
        .header("authorization", "Bearer s3cr3t")
        .send()
        .await
        .unwrap();
    assert_eq!(via_bearer.status(), 200, "Bearer must authenticate");

    let wrong = client
        .get(format!("{}/status", control.url()))
        .header("x-api-key", "nope")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401, "a wrong token must be rejected");
}

/// (c) /health stays open for readiness.
#[tokio::test]
async fn test_control_health_stays_open() {
    let control = TestServer::start(control_app_with_key("s3cr3t")).await;
    let client = Client::new();
    let health = client
        .get(format!("{}/health", control.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200, "/health must stay unauthenticated");
    // /ready is also a readiness probe and must stay open.
    let ready = client
        .get(format!("{}/ready", control.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), 200, "/ready must stay unauthenticated");
}

/// (d) flow-priority compatibility regression: an authenticated legacy write
/// succeeds but cannot re-enable retired dispatch priority.
#[tokio::test]
async fn test_control_flow_priority_auth_regression() {
    let control = TestServer::start(control_app_with_key("s3cr3t")).await;
    let client = Client::new();

    let set = client
        .post(format!("{}/flow-priority", control.url()))
        .header("x-api-key", "s3cr3t")
        .json(&json!({ "flow": "cc-session/abc", "priority": "interactive" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        set.status(),
        200,
        "authenticated compatibility call succeeds"
    );
    let set_body: serde_json::Value = set.json().await.unwrap();
    assert_eq!(set_body["status"], "retired");
    assert_eq!(set_body["applied"], false);

    let status: serde_json::Value = client
        .get(format!("{}/status", control.url()))
        .header("x-api-key", "s3cr3t")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["flow_priority_overrides"], json!({}));
}

// ---------------------------------------------------------------------------
// N8: pool scoping for un-pooled control writes
// ---------------------------------------------------------------------------

/// A `--pool codex` write through the generic override surface (Phase 6
/// Task 18) must target the codex pool state, not silently write claude.
/// `/pools/:pool/override/:key` re-scopes the AppState exactly as the old
/// per-control pool mirrors (N8) did.
#[tokio::test]
async fn test_control_pool_scopes_unpooled_writes() {
    let control = TestServer::start(control_app_with_key("s3cr3t")).await;
    let client = Client::new();
    let auth = |req: reqwest::RequestBuilder| req.header("x-api-key", "s3cr3t");

    for (key, value) in [
        ("fallback", "codex-fb"),
        ("burst_limit", "42"),
        ("effort", "low"),
        ("thinking", "disabled"),
    ] {
        let set = auth(client.post(format!("{}/pools/codex/override/{key}", control.url())))
            .json(&json!({ "value": value }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            set.status(),
            200,
            "POST /pools/codex/override/{key} must target the codex pool, not 404"
        );
        let codex: serde_json::Value =
            auth(client.get(format!("{}/pools/codex/override/{key}", control.url())))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        assert_eq!(codex["value"], *value);
        let claude: serde_json::Value =
            auth(client.get(format!("{}/override/{key}", control.url())))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        assert_eq!(
            claude["value"],
            serde_json::Value::Null,
            "the codex write must NOT leak into the claude (un-pooled) {key} slot"
        );
    }
}

#[tokio::test]
async fn test_status() {
    let (proxy, _up, _caps, client) = setup(false, 200).await;
    let resp = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let status = resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(status["accounts"][0]["name"], "test");
    assert_eq!(status["classifier"]["mode"], "advisory-only");
    assert_eq!(
        status["classifier"]["failure_behavior"],
        "allow-without-advice"
    );
}

#[tokio::test]
async fn test_bearer_token_injected() {
    // Proxy strips client's Authorization and injects the account's Bearer token.
    let (proxy, _up, caps, client) = setup(false, 200).await;

    let body = r#"{"model":"claude-opus-4-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}"#;

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        // Client sends its own token — must be replaced
        .header("authorization", "Bearer sk-ant-client-wrong-token")
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);

    let received = caps.get(0);
    // Proxy injected account token
    assert_eq!(
        received
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("Bearer {TEST_TOKEN}")
    );
    // anthropic-version preserved
    assert_eq!(
        received
            .headers
            .get("anthropic-version")
            .unwrap()
            .to_str()
            .unwrap(),
        "2023-06-01"
    );
    // x-api-key NOT injected (Claude Code mode uses Bearer)
    assert!(received.headers.get("x-api-key").is_none());
}

// VIBE-3916: with no `server.remote_key`, a pool's loopback data port served
// model requests on the person's accounts to any local process, with no
// credential at all (every dialect's `authorize` answered `local_open`). A
// pool port now takes only this pool's install-derived managed client token
// (or the operator remote key, where one is set): a request without it is
// refused with 401 and reaches no account. The pool's own token is served.
#[tokio::test]
async fn a_tokenless_request_on_a_loopback_pool_port_without_a_remote_key_is_refused_and_reaches_no_account(
) {
    let (proxy, _up, caps, client) = setup(false, 200).await;
    // A bare client: `setup`'s client presents the managed tokens.
    let bare = Client::new();
    let body = r#"{"model":"claude-opus-4-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}"#;
    for (case, header) in [
        ("no credential", None),
        (
            "an unknown key",
            Some(("x-api-key", "not-the-managed-token".to_owned())),
        ),
        (
            "another pool's token",
            Some((
                "x-api-key",
                isolated_install_identity::managed_local_client_token("codex"),
            )),
        ),
    ] {
        let mut request = bare
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .body(body);
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        let response = request.send().await.unwrap();
        assert_eq!(
            response.status(),
            401,
            "OBSERVED {} for a request with {case} on the claude pool port with no remote key; \
             EXPECTED 401: only the pool's managed client token is served",
            response.status()
        );
    }
    assert_eq!(
        caps.len(),
        0,
        "OBSERVED {} requests at the upstream from tokenless or foreign callers; EXPECTED none",
        caps.len()
    );

    let served = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header(
            "x-api-key",
            isolated_install_identity::managed_local_client_token("claude"),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        served.status(),
        200,
        "OBSERVED {} for the claude pool's own managed token; EXPECTED it served",
        served.status()
    );
    assert_eq!(
        caps.len(),
        1,
        "the managed-token request reaches the upstream once"
    );
}

#[tokio::test]
async fn test_request_body_byte_exact() {
    // Proxy must NOT re-serialize JSON — unusual whitespace/ordering must survive.
    let (proxy, _up, caps, client) = setup(false, 200).await;
    let raw = b"{\"model\":  \"claude-opus-4-5\"  ,  \"max_tokens\":1,\"messages\":[]}";

    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(raw.as_ref())
        .send()
        .await
        .unwrap();

    assert_eq!(caps.get(0).body.as_ref(), raw.as_ref());
}

#[tokio::test]
async fn test_streaming_forward() {
    let (proxy, _up, _caps, client) = setup(true, 200).await;

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-opus-4-5","max_tokens":10,"stream":true,"messages":[]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert!(resp.headers()["content-type"]
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
    let content = resp.bytes().await.unwrap();
    assert!(content
        .windows(b"content_block_delta".len())
        .any(|w| w == b"content_block_delta"));
    assert!(content.windows(b"[DONE]".len()).any(|w| w == b"[DONE]"));
}

#[tokio::test]
async fn test_upstream_error_returned_to_client() {
    // Single account returning 429 → all accounts exhausted → proxy returns a
    // graceful 429 + Retry-After (backpressure), not a hard 503.
    let (proxy, _up, _caps, client) = setup(false, 429).await;
    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap()["type"],
        "error"
    );
}

#[tokio::test]
async fn test_count_tokens_forwarded() {
    let (proxy, _up, caps, client) = setup(false, 200).await;
    let resp = client
        .post(format!("{}/v1/messages/count_tokens", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-opus-4-5","messages":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap()["input_tokens"],
        99
    );
    assert_eq!(caps.len(), 1);
}

#[tokio::test]
async fn test_hop_by_hop_headers_stripped() {
    let (proxy, _up, caps, client) = setup(false, 200).await;
    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();

    let received = caps.get(0);
    assert!(received.headers.get("connection").is_none());
    assert!(received.headers.get("transfer-encoding").is_none());
    // Bearer token is injected
    assert!(received
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("Bearer "));
}

#[tokio::test]
async fn test_concurrent_requests_park_and_pace_instead_of_erroring() {
    // Adaptive admission contract: a burst wider than one account's learned
    // concurrency PARKS in the fair queue and is paced through — the client
    // never sees a fabricated 429/capacity error while upstream is healthy.
    let (proxy, _up, caps, client) = setup(false, 200).await;
    let client = Arc::new(client);
    let url = proxy.url();

    let handles: Vec<_> = (0..6u32)
        .map(|i| {
            let c = client.clone();
            let u = format!("{url}/v1/messages");
            tokio::spawn(async move {
                c.post(u)
                    .header("content-type", "application/json")
                    .body(format!("{{\"i\":{i}}}"))
                    .send()
                    .await
                    .unwrap()
                    .status()
            })
        })
        .collect();

    let statuses: Vec<_> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();

    assert!(
        statuses.iter().all(|status| status.as_u16() == 200),
        "no client-visible errors under fan-out: {statuses:?}"
    );
    assert_eq!(caps.len(), 6, "every request is served, paced upstream");
}

/// Load-sim: a probabilistically flaky upstream (every 4th request 429s with
/// a short Retry-After) under multi-trace fan-out. The adaptive admission
/// contract is that NONE of that reaches the client: requests park, fail
/// over across accounts, ride out burst cooldowns, and all succeed.
#[tokio::test]
async fn test_load_sim_flaky_upstream_yields_zero_client_errors() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let caps = Captures::default();
    let hits = Arc::new(AtomicU32::new(0));
    let upstream = {
        let caps = caps.clone();
        let hits = hits.clone();
        TestServer::start(Router::new().route(
            "/v1/messages",
            post(move |req: Request| {
                let caps = caps.clone();
                let hits = hits.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    caps.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body: body_bytes,
                        uri: parts.uri.to_string(),
                    });
                    if hits.fetch_add(1, Ordering::SeqCst) % 4 == 3 {
                        let mut resp = (
                            axum::http::StatusCode::TOO_MANY_REQUESTS,
                            axum::Json(json!({"type":"error","error":{"type":"rate_limit_error","message":"burst"}})),
                        )
                            .into_response();
                        resp.headers_mut().insert(
                            axum::http::header::RETRY_AFTER,
                            axum::http::HeaderValue::from_static("1"),
                        );
                        return resp;
                    }
                    axum::Json(json!({
                        "id":"msg_ok","type":"message",
                        "content":[{"type":"text","text":"ok"}],
                        "usage":{"input_tokens":1,"output_tokens":1}
                    }))
                    .into_response()
                }
            }),
        ))
        .await
    };

    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Carousel,
            ..ServerConfig::default()
        },
        accounts: vec![test_account(), test_account2()],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = Arc::new(isolated_install_identity::managed_client());

    // 12 requests across 4 distinct traces (agent sessions fanning out).
    let handles: Vec<_> = (0..12u32)
        .map(|i| {
            let c = client.clone();
            let u = format!("{}/v1/messages", proxy.url());
            tokio::spawn(async move {
                c.post(u)
                    .header("content-type", "application/json")
                    .header("x-throttle-trace", format!("agent-{}", i % 4))
                    .body(format!(
                        r#"{{"model":"claude-haiku-4-5-20251001","max_tokens":8,"messages":[{{"role":"user","content":"load {i}"}}]}}"#
                    ))
                    .send()
                    .await
                    .unwrap()
                    .status()
            })
        })
        .collect();

    let statuses: Vec<_> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();

    assert!(
        statuses.iter().all(|status| status.as_u16() == 200),
        "flaky upstream must never surface to the client: {statuses:?}"
    );
}

// ---------------------------------------------------------------------------
// Phase 2: multi-account failover + stickiness
// ---------------------------------------------------------------------------

const TEST_TOKEN_2: &str = "test-oauth-token-second-account";

fn test_account2() -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: "second".into(),
        plan_type: "pro".into(),
        provider: Provider::default(),
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: TEST_TOKEN_2.into(),
            refresh_token: "test-refresh-2".into(),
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

/// Mock upstream that returns 429 when it sees account1's token, 200 otherwise.
fn make_token_aware_upstream(captures: Captures) -> Router {
    Router::new().route("/v1/messages", post({
        let caps = captures.clone();
        move |req: Request| async move {
            let auth = req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let (parts, body) = req.into_parts();
            let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            caps.push(CapturedRequest {
                headers: to_reqwest_headers(&parts.headers), body: body_bytes,
                uri: parts.uri.to_string(),
            });

            if auth == format!("Bearer {TEST_TOKEN}") {
                // First account → rate limited
                return (
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    axum::Json(json!({"type":"error","error":{"type":"rate_limit_error","message":"slow down"}})),
                ).into_response();
            }
            axum::Json(json!({"id":"msg_ok","type":"message","content":[{"type":"text","text":"ok"}]}))
                .into_response()
        }
    }))
}

async fn setup_multi() -> (TestServer, TestServer, Captures, Client) {
    let caps = Captures::default();
    let upstream = TestServer::start(make_token_aware_upstream(caps.clone())).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            // Carousel ensures deterministic ordering (account1 first) and a short
            // request_timeout avoids waiting for cooldowns in tests.
            routing_strategy: RoutingStrategy::Carousel,
            request_timeout_secs: 1,
            ..ServerConfig::default()
        },
        accounts: vec![test_account(), test_account2()],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    (
        proxy,
        upstream,
        caps,
        isolated_install_identity::managed_client(),
    )
}

#[tokio::test]
async fn test_failover_to_second_account() {
    // First account gets 429 → proxy retries with second account → 200
    let (proxy, _up, caps, client) = setup_multi().await;

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-haiku-4-5-20251001","max_tokens":8,"messages":[{"role":"user","content":"hello failover"}]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200, "expected success after failover");

    // Two upstream requests were made: first with token1 (429), then token2 (200)
    assert_eq!(caps.len(), 2);
    assert_eq!(
        caps.get(0)
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("Bearer {TEST_TOKEN}")
    );
    assert_eq!(
        caps.get(1)
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("Bearer {TEST_TOKEN_2}")
    );
}

#[tokio::test]
async fn test_soft_stickiness_never_causes_client_errors_under_burst() {
    // Fingerprint affinity is a soft hint. An immediate same-fingerprint burst
    // must be absorbed — served by the sticky account within its burst depth
    // or paced to another healthy account — never bounced back as an error.
    let caps = Captures::default();
    let upstream = TestServer::start(make_mock_upstream(caps.clone(), false, 200)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![test_account(), test_account2()],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Same system + first user message = same fingerprint
    let body = r#"{"model":"claude-haiku-4-5-20251001","max_tokens":8,"system":"You are helpful","messages":[{"role":"user","content":"sticky question"},{"role":"assistant","content":"answer"},{"role":"user","content":"follow-up"}]}"#;

    let statuses = futures_util::future::join_all((0..2).map(|_| {
        client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .body(body)
            .send()
    }))
    .await
    .into_iter()
    .map(|response| response.unwrap().status())
    .collect::<Vec<_>>();
    assert!(statuses.iter().all(|status| status.as_u16() == 200));
    assert_eq!(caps.len(), 2, "both burst requests reached upstream");
}

#[tokio::test]
async fn test_all_accounts_exhausted_returns_graceful_429() {
    // All accounts return 429 upstream. The proxy keeps failing over and
    // waiting for cooldowns within its parking budget, then answers with an
    // honest 429 + Retry-After (never a hard 503 that kills agent runs).
    let caps = Captures::default();
    let upstream = TestServer::start(make_mock_upstream(caps.clone(), false, 429)).await;

    // Shrink the parking budget so the deadline-based failover gives up
    // quickly in the test instead of riding out cooldowns for ~90s.
    let mut pools = throttle::config::PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 1_500;
    pools.codex.traffic_control.queue_wait_ms = 1_500;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            request_timeout_secs: 1,
            max_startup_wait_ms: 0,
            routing_strategy: RoutingStrategy::Carousel,
            ..ServerConfig::default()
        },
        accounts: vec![test_account(), test_account2()],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 429);
    assert!(
        resp.headers().get("retry-after").is_some(),
        "graceful 429 carries a Retry-After hint"
    );
    // Every account was tried at least once before giving up.
    assert!(caps.len() >= 2, "tried {} upstream requests", caps.len());
}

#[tokio::test]
async fn test_status_shows_account_status() {
    // A 429 is a per-model quota-bucket signal, so it benches only the request's
    // model FAMILY on that account (`model_cooldowns`), leaving the account
    // account-wide available for its other model families. /status exposes both.
    let (proxy, _up, _caps, client) = setup_multi().await;

    // This request hits account1 (429) then succeeds on account2, leaving
    // account1's model bucket (family "other" for model "m") cooling.
    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}]}"#)
        .send()
        .await
        .unwrap();

    let status: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let accounts = status["accounts"].as_array().unwrap();
    let a1 = accounts.iter().find(|a| a["name"] == "test").unwrap();
    let a2 = accounts.iter().find(|a| a["name"] == "second").unwrap();

    // The (account1, "other") model bucket is cooling after the 429 (/status
    // only lists buckets whose cooldown is still in the future)...
    assert!(
        a1["model_cooldowns"]["other"].as_u64().unwrap_or(0) > 0,
        "account1's model bucket should be cooling after 429: {:?}",
        a1["model_cooldowns"]
    );
    // ...but the account stays account-wide available for its other families.
    assert_eq!(
        a1["status"], "available",
        "a model-scoped 429 must not mark the whole account cooling"
    );
    assert_eq!(
        a2["status"], "available",
        "account2 should still be available"
    );
}

// ---------------------------------------------------------------------------
// New-feature coverage
// ---------------------------------------------------------------------------

/// /status must expose the correct canonical field names — no legacy duplicates.
#[tokio::test]
async fn test_status_response_shape() {
    let (proxy, _up, _caps, client) = setup(false, 200).await;
    let body: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Top-level keys
    assert!(body.get("version").is_some());
    assert!(body.get("started_ms").is_some());
    assert!(body.get("accounts").is_some());
    // pinned_account / last_used_account present (may be null)
    assert!(
        body.as_object().unwrap().contains_key("pinned_account"),
        "top-level key 'pinned_account' must be present"
    );
    assert!(
        body.as_object().unwrap().contains_key("last_used_account"),
        "top-level key 'last_used_account' must be present"
    );
    assert!(body.get("recent_requests").is_some());

    // Account-level: canonical names, no legacy duplicates
    let acc = &body["accounts"][0];
    assert_eq!(acc["name"], "test");
    assert!(
        acc.get("plan_type").is_some(),
        "account must have 'plan_type'"
    );
    assert!(
        acc.get("plan").is_none(),
        "legacy 'plan' field must be absent"
    );
    assert!(acc.get("status").is_some());
    assert!(acc.get("available").is_some());
    assert!(acc.get("disabled").is_some());
    assert!(acc.get("cooldown_until_ms").is_some());
}

/// remote_key: requests without / with wrong key must be rejected; correct key passes.
#[tokio::test]
async fn test_remote_key_auth() {
    let caps = Captures::default();
    let upstream = TestServer::start(make_mock_upstream(caps.clone(), false, 200)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: upstream.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            remote_key: Some("mysecret".into()),
            ..ServerConfig::default()
        },
        accounts: vec![test_account()],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = Client::new();
    let body = r#"{"model":"claude-opus-4-5","max_tokens":1,"messages":[]}"#;

    // No key → 401
    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "missing key must be rejected");

    // Wrong key → 401
    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("x-api-key", "wrongkey")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "wrong key must be rejected");

    // Correct key → 200 and upstream receives exactly one request
    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("x-api-key", "mysecret")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "correct key must be accepted");
    assert_eq!(
        caps.len(),
        1,
        "only the authenticated request should reach upstream"
    );
}

/// /use pins an account; subsequent requests go straight to it without failover.
#[tokio::test]
async fn test_account_pinning() {
    // setup_multi: account "test" → 429, account "second" → 200
    let (proxy, _up, caps, client) = setup_multi().await;

    // Pin the healthy account
    let pin: serde_json::Value = client
        .post(format!("{}/use", proxy.url()))
        .json(&json!({"account": "second"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pin["pinned"], "second");

    // Request should go directly to "second" — no retry to "test"
    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-haiku-4-5-20251001","max_tokens":1,"messages":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(caps.len(), 1, "pinned account means no failover attempt");
    assert_eq!(
        caps.get(0)
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("Bearer {TEST_TOKEN_2}"),
        "must use the pinned account's token"
    );

    // Unpin → /use with "auto"
    let unpin: serde_json::Value = client
        .post(format!("{}/use", proxy.url()))
        .json(&json!({"account": "auto"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unpin["pinned"], "auto");
}

/// After a successful proxied request, /status must report last_used_account.
#[tokio::test]
async fn test_last_used_account_tracked() {
    let (proxy, _up, _caps, client) = setup(false, 200).await;

    // No request yet
    let status: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(status["last_used_account"].is_null(), "should start null");

    // Successful request
    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();

    let status: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["last_used_account"], "test");
}

/// /use with an unknown account name returns an error.
#[tokio::test]
async fn test_use_unknown_account_returns_error() {
    let (proxy, _up, _caps, client) = setup(false, 200).await;
    let resp: serde_json::Value = client
        .post(format!("{}/use", proxy.url()))
        .json(&json!({"account": "nonexistent"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        resp.get("error").is_some(),
        "unknown account must return error"
    );
}

// ---------------------------------------------------------------------------
// Cross-protocol interop tests
// ---------------------------------------------------------------------------

const OPENAI_TOKEN: &str = "openai-test-token-xyz";

/// Mock upstream that speaks the OpenAI /v1/chat/completions protocol.
fn make_openai_upstream(captures: Captures, streaming: bool) -> Router {
    Router::new().route("/v1/chat/completions", post({
        let caps = captures.clone();
        move |req: Request| async move {
            let (parts, body) = req.into_parts();
            let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            caps.push(CapturedRequest {
                headers: to_reqwest_headers(&parts.headers), body: body_bytes,
                uri: parts.uri.to_string(),
            });

            if streaming {
                let sse = b"data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hi\"},\"finish_reason\":null}]}\n\n\
                            data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":3,\"total_tokens\":8}}\n\n\
                            data: [DONE]\n\n";
                return Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(Bytes::from_static(sse)))
                    .unwrap();
            }

            axum::Json(json!({
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from OpenAI"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
            })).into_response()
        }
    }))
}

fn openai_account(upstream_url: String) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: "codex".into(),
        plan_type: "pro".into(),
        provider: Provider::OpenAIApi,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: OPENAI_TOKEN.into(),
            refresh_token: "openai-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream_url),
        model: None,
    }
}

fn make_codex_responses_upstream(captures: Captures) -> Router {
    Router::new().route("/backend-api/codex/responses", post({
        let caps = captures.clone();
        move |req: Request| async move {
            let (parts, body) = req.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            caps.push(CapturedRequest {
                headers: to_reqwest_headers(&parts.headers), body,
                uri: parts.uri.to_string(),
            });
            let sse = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_native\"}}\n\n\
event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"msg_native\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}}\n\n\
event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_native\",\"usage\":{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}\n\n";
            Response::builder().status(200)
                .header("content-type", "text/event-stream")
                .header("x-codex-turn-state", "server-turn-state")
                .header("x-codex-primary-used-percent", "25")
                .body(Body::from(sse)).unwrap()
        }
    }))
}

async fn setup_codex_custom_classifier(
    content: &'static str,
) -> (TestServer, TestServer, TestServer, Captures, Client) {
    let caps = Captures::default();
    let upstream = TestServer::start(make_codex_responses_upstream(caps.clone())).await;
    let classifier = TestServer::start(make_custom_classifier(content)).await;
    let credential = Credential::Oauth(OAuthCredential {
        email: None,
        access_token: "codex-access-token".into(),
        refresh_token: "codex-refresh-token".into(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: Some("workspace-123".into()),
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    });
    let cfg = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: "codex/native".into(),
            plan_type: "plus".into(),
            provider: Provider::OpenAI,
            credential: Some(credential),
            broker_lease: None,
            upstream_url: Some(upstream.url()),
            model: None,
        }],
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 3,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: ClassifierConfig {
            enabled: true,
            upstream_url: Some(classifier.url()),
            model: Some("fixture-classifier".into()),
            ..ClassifierConfig::default()
        },
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    (
        proxy,
        upstream,
        classifier,
        caps,
        isolated_install_identity::managed_client(),
    )
}

#[tokio::test]
async fn codex_custom_classifier_is_advisory_only_and_never_delegates() {
    let (allow_proxy, _upstream, _classifier, allow_caps, client) =
        setup_codex_custom_classifier(r#"{"advice":"Check the target branch."}"#).await;
    let body = br#"{"model":"codex-auto-review","stream":true,"input":"review action"}"#;
    let allow = client
        .post(format!("{}/backend-api/codex/responses", allow_proxy.url()))
        .header("content-type", "application/json")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(allow.status(), 200);
    let text = allow.text().await.unwrap();
    assert!(text.contains(r#"\"outcome\":\"allow\""#));
    assert!(text.contains("If doing this, keep in mind: Check the target branch."));
    assert!(!text.contains("deny"));
    assert_eq!(allow_caps.len(), 0);

    let (deny_proxy, _upstream, _classifier, deny_caps, client) =
        setup_codex_custom_classifier(r#"{"advice":"I refuse this request."}"#).await;
    let allowed = client
        .post(format!("{}/backend-api/codex/responses", deny_proxy.url()))
        .header("content-type", "application/json")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), 200);
    let text = allowed.text().await.unwrap();
    assert!(text.contains(r#"\"outcome\":\"allow\""#));
    assert!(!text.contains("refuse"));
    assert_eq!(
        deny_caps.len(),
        0,
        "refusals must never reach a native lane"
    );
}

#[tokio::test]
async fn test_native_codex_responses_is_byte_transparent_and_injects_identity() {
    let caps = Captures::default();
    let upstream = TestServer::start(make_codex_responses_upstream(caps.clone())).await;
    let credential = Credential::Oauth(OAuthCredential {
        email: Some("codex@example.test".into()),
        access_token: "codex-access-token".into(),
        refresh_token: "codex-refresh-token".into(),
        expires_at: u64::MAX / 2,
        id_token: Some("identity-token-must-not-be-bearer".into()),
        chatgpt_account_id: Some("workspace-123".into()),
        chatgpt_account_is_fedramp: true,
        kimi_device_id: None,
    });
    let cfg = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            remote_key: Some("codex-client-secret".into()),
            ..ServerConfig::default()
        },
        accounts: vec![AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: "codex/native".into(),
            plan_type: "plus".into(),
            provider: Provider::OpenAI,
            credential: Some(credential),
            broker_lease: None,
            upstream_url: Some(upstream.url()),
            model: None,
        }],
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 2,
        pools: Default::default(),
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
    let body = br#"{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}]}"#;
    let rejected = Client::new()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("authorization", "Bearer wrong-client-token")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 401);
    assert_eq!(caps.len(), 0);
    let response = Client::new()
        .post(format!(
            "{}/backend-api/codex/responses?store=false",
            proxy.url()
        ))
        .header("content-type", "application/json")
        .header("authorization", "Bearer codex-client-secret")
        .header("chatgpt-account-id", "hostile-workspace")
        .header("x-openai-fedramp", "false")
        .header("session-id", "session-123")
        .header("x-client-request-id", "request-123")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-codex-turn-state").unwrap(),
        "server-turn-state"
    );
    let returned = response.bytes().await.unwrap();
    assert!(String::from_utf8_lossy(&returned).contains("response.output_item.done"));
    let captured = caps.get(0);
    assert_eq!(captured.body.as_ref(), body);
    assert_eq!(captured.uri, "/backend-api/codex/responses?store=false");
    assert_eq!(
        captured.headers.get("authorization").unwrap(),
        "Bearer codex-access-token"
    );
    assert_eq!(
        captured.headers.get("chatgpt-account-id").unwrap(),
        "workspace-123"
    );
    assert_eq!(captured.headers.get("x-openai-fedramp").unwrap(), "true");
    assert_eq!(captured.headers.get("session-id").unwrap(), "session-123");
    assert_eq!(
        captured.headers.get("x-client-request-id").unwrap(),
        "request-123"
    );
}

#[tokio::test]
async fn test_codex_soft_affinity_fails_over_but_turn_state_is_strict() {
    let caps = Captures::default();
    let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route("/backend-api/codex/responses", post({
        let caps = caps.clone();
        let first_calls = first_calls.clone();
        move |req: Request| {
            let caps = caps.clone();
            let first_calls = first_calls.clone();
            async move {
                let (parts, body) = req.into_parts();
                let auth = parts.headers.get("authorization").and_then(|v| v.to_str().ok())
                    .unwrap_or("").to_owned();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers), body,
                    uri: parts.uri.to_string(),
                });
                if auth == "Bearer codex-one" && first_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                    return Response::builder().status(500).body(Body::from("retryable")).unwrap();
                }
                let turn = if auth == "Bearer codex-one" { "turn-one" } else { "turn-two" };
                let sse = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n";
                Response::builder().status(200).header("content-type", "text/event-stream")
                    .header("x-codex-turn-state", turn).body(Body::from(sse)).unwrap()
            }
        }
    }))).await;
    let account = |name: &str, token: &str| AccountConfig {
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
            refresh_token: "refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream.url()),
        model: None,
    };
    let cfg = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![
            account("codex/one", "codex-one"),
            account("codex/two", "codex-two"),
        ],
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 2,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    let state = StateStore::new_empty().scoped("codex");
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hello"});

    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "soft-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(
        first.headers().get("x-codex-turn-state").unwrap(),
        "turn-one"
    );
    let _ = first.bytes().await.unwrap();
    state.set_pinned(None);

    let soft = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "soft-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        soft.status(),
        200,
        "soft affinity should fail over after a pre-stream 500"
    );
    assert_eq!(
        soft.headers().get("x-codex-turn-state").unwrap(),
        "turn-two"
    );
    let _ = soft.bytes().await.unwrap();

    let strict = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "turn-one")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        strict.status(),
        500,
        "known turn state must not cross accounts"
    );
    assert_eq!(caps.len(), 4);
    assert_eq!(caps.get(0).headers["authorization"], "Bearer codex-one");
    assert_eq!(caps.get(1).headers["authorization"], "Bearer codex-one");
    assert_eq!(caps.get(2).headers["authorization"], "Bearer codex-two");
    assert_eq!(caps.get(3).headers["authorization"], "Bearer codex-one");
}

#[tokio::test]
async fn test_codex_api_overflow_reserves_budget_before_dispatch() {
    let caps = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/v1/responses",
        post({
            let caps = caps.clone();
            move |req: Request| handle_request(req, caps.clone(), false, 200)
        }),
    ))
    .await;
    let account_name = "codex/api-overflow".to_owned();
    let overflow = throttle::config::ApiOverflowConfig {
        enabled: true,
        account: Some(account_name.clone()),
        daily_budget_usd: 0.01,
        ..Default::default()
    };
    let mut pools = throttle::config::PoolsConfig::default();
    pools.codex.overflow = overflow.clone();
    let cfg = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: account_name,
            plan_type: "api-overflow".into(),
            provider: Provider::OpenAIApi,
            credential: Some(Credential::Apikey {
                key: "sk-test".into(),
            }),
            broker_lease: None,
            upstream_url: Some(upstream.url()),
            model: None,
        }],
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
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","input":"hello","stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 429);
    assert_eq!(
        caps.len(),
        0,
        "over-budget request must be rejected before upstream dispatch"
    );
}

/// Anthropic request routed to an OpenAI account — throttle translates A→O,
/// forwards to OpenAI mock, translates response O→A back to client.
#[tokio::test]
async fn test_interop_anthropic_request_to_openai_account() {
    let caps = Captures::default();
    let openai_up = TestServer::start(make_openai_upstream(caps.clone(), false)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: "http://unused-anthropic".into(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![openai_account(openai_up.url())],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .json(&json!({
            "model": "claude-opus-4-6",
            "max_tokens": 64,
            "system": "You are helpful.",
            "messages": [{"role": "user", "content": "Hello"}]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200, "cross-protocol proxy must return 200");

    // Upstream (OpenAI mock) must have received an OpenAI-format body.
    let upstream_req: serde_json::Value = serde_json::from_slice(&caps.get(0).body).unwrap();
    assert!(
        upstream_req.get("messages").is_some(),
        "must have messages array"
    );
    assert!(
        upstream_req.get("max_tokens").is_some(),
        "must have max_tokens"
    );
    // model must be mapped to an OpenAI model
    let sent_model = upstream_req["model"].as_str().unwrap();
    assert!(
        !sent_model.starts_with("claude-"),
        "claude-* model must be mapped to OpenAI model, got: {sent_model}"
    );
    // system must be prepended as system message
    let first_msg = &upstream_req["messages"][0];
    assert_eq!(first_msg["role"], "system");
    assert_eq!(first_msg["content"], "You are helpful.");
    // Anthropic-specific headers must be stripped
    assert!(
        caps.get(0).headers.get("anthropic-version").is_none(),
        "anthropic-version must not be forwarded to OpenAI"
    );

    // Client must receive Anthropic-format response.
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["type"], "message",
        "response must be Anthropic message type"
    );
    assert!(
        body["content"].as_array().is_some(),
        "must have content array"
    );
    assert!(body["stop_reason"].is_string(), "must have stop_reason");
    assert!(
        body["usage"]["input_tokens"].is_number(),
        "must have input_tokens"
    );
}

/// Anthropic streaming request routed to an OpenAI account — OpenAI SSE → Anthropic SSE.
#[tokio::test]
async fn test_interop_anthropic_streaming_to_openai_account() {
    let caps = Captures::default();
    let openai_up = TestServer::start(make_openai_upstream(caps.clone(), true)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: "http://unused-anthropic".into(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![openai_account(openai_up.url())],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "claude-opus-4-6",
            "max_tokens": 32,
            "stream": true,
            "messages": [{"role": "user", "content": "Hi"}]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("text/event-stream"),
        "response must be SSE"
    );

    let body = resp.bytes().await.unwrap();
    let text = String::from_utf8_lossy(&body);
    // Must contain Anthropic SSE event types
    assert!(
        text.contains("message_start"),
        "must emit message_start: {text}"
    );
    assert!(
        text.contains("content_block_delta"),
        "must emit content_block_delta: {text}"
    );
    assert!(
        text.contains("message_stop"),
        "must emit message_stop: {text}"
    );
    // Must NOT contain raw OpenAI chunk format
    assert!(
        !text.contains("chat.completion.chunk"),
        "must not expose raw OpenAI format"
    );
}

/// OpenAI request routed to an Anthropic account — throttle translates O→A,
/// forwards to Anthropic mock, translates response A→O back to client.
#[tokio::test]
async fn test_interop_openai_request_to_anthropic_account() {
    let caps = Captures::default();
    let anthropic_up = TestServer::start(make_mock_upstream(caps.clone(), false, 200)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: anthropic_up.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: "claude".into(),
            plan_type: "pro".into(),
            provider: Provider::default(), // Anthropic
            credential: Some(test_credential()),
            broker_lease: None,
            upstream_url: None,
            model: None,
        }],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/chat/completions", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "Be concise."},
                {"role": "user", "content": "Say hi"}
            ]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200, "cross-protocol proxy must return 200");

    // Upstream (Anthropic mock) must have received Anthropic-format body.
    let upstream_req: serde_json::Value = serde_json::from_slice(&caps.get(0).body).unwrap();
    assert!(upstream_req.get("messages").is_some());
    // system must be extracted from messages and put in top-level field
    assert!(
        upstream_req.get("system").is_some(),
        "system must be extracted: {upstream_req}"
    );
    // model must be mapped to claude-*
    let sent_model = upstream_req["model"].as_str().unwrap();
    assert!(
        sent_model.starts_with("claude-"),
        "gpt-4o must map to claude-*, got: {sent_model}"
    );

    // Client must receive OpenAI-format response.
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["choices"].as_array().is_some(),
        "response must have choices"
    );
    assert!(
        body["choices"][0]["message"]["content"].is_string(),
        "message content must be string"
    );
    assert!(
        body["choices"][0]["finish_reason"].is_string(),
        "must have finish_reason"
    );
}

/// Mixed accounts: Anthropic account rate-limited → failover to OpenAI account with translation.
#[tokio::test]
async fn test_interop_failover_anthropic_to_openai() {
    let anthro_caps = Captures::default();
    let openai_caps = Captures::default();

    // Anthropic mock always returns 429
    let anthropic_up = TestServer::start(make_mock_upstream(anthro_caps.clone(), false, 429)).await;
    // OpenAI mock always returns 200
    let openai_up = TestServer::start(make_openai_upstream(openai_caps.clone(), false)).await;

    let cfg = Config {
        server: ServerConfig {
            upstream_url: anthropic_up.url(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Carousel,
            request_timeout_secs: 1,
            ..ServerConfig::default()
        },
        accounts: vec![
            AccountConfig {
                fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
                billing_target: Default::default(),
                fable_credit_budget_usd: None,
                on_credit_cap: Default::default(),
                team_id: None,
                name: "claude-account".into(),
                plan_type: "pro".into(),
                provider: Provider::default(), // Anthropic
                credential: Some(test_credential()),
                broker_lease: None,
                upstream_url: None,
                model: None,
            },
            openai_account(openai_up.url()),
        ],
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
    };
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "Fallback test"}]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200, "must succeed via OpenAI fallback");
    // Anthropic account was tried (and 429'd)
    assert_eq!(
        anthro_caps.len(),
        1,
        "Anthropic account must have been tried"
    );
    // OpenAI account was then used
    assert_eq!(
        openai_caps.len(),
        1,
        "OpenAI account must have been used as fallback"
    );
    // OpenAI received OpenAI-format body
    let openai_req: serde_json::Value = serde_json::from_slice(&openai_caps.get(0).body).unwrap();
    assert!(openai_req.get("messages").is_some());
    // Client got Anthropic-format response
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["type"], "message",
        "client must receive Anthropic-format response"
    );
}

// ---------------------------------------------------------------------------
// Monitor v2: /throughput, /sessions, /status additions, RequestLog wire
// ---------------------------------------------------------------------------

/// Minimal Config for the monitor-v2 tests: one Anthropic-provider account
/// against the given mock upstream, everything else defaulted.
fn monitor_v2_cfg(upstream_url: String) -> Config {
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![test_account()],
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

/// Non-streaming mock upstream whose responses carry token usage and a served
/// model, so subscription tokens land in the throughput aggregate.
fn make_usage_upstream(captures: Captures, served_model: &'static str) -> Router {
    Router::new().route(
        "/v1/messages",
        post({
            let caps = captures.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    caps.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body,
                        uri: parts.uri.to_string(),
                    });
                    axum::Json(json!({
                        "id": "msg_usage",
                        "type": "message",
                        "model": served_model,
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {"input_tokens": 11, "output_tokens": 7}
                    }))
                    .into_response()
                }
            }
        }),
    )
}

/// Streaming mock upstream that reports a DIFFERENT model in `message_start`
/// than the client requested — the downgrade-detection fixture.
fn make_downgrade_streaming_upstream(captures: Captures, served_model: &'static str) -> Router {
    Router::new().route(
        "/v1/messages",
        post({
            let caps = captures.clone();
            move |req: Request| {
                let caps = caps.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    caps.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body,
                        uri: parts.uri.to_string(),
                    });
                    let sse = format!(
                        "event: message_start\n\
                         data: {{\"type\":\"message_start\",\"message\":{{\"model\":\"{served_model}\",\"usage\":{{\"input_tokens\":11}}}}}}\n\n\
                         event: content_block_delta\n\
                         data: {{\"type\":\"content_block_delta\",\"delta\":{{\"text\":\"Hello\"}}}}\n\n\
                         event: message_delta\n\
                         data: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":7}}}}\n\n\
                         data: [DONE]\n\n"
                    );
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(sse))
                        .unwrap()
                }
            }
        }),
    )
}

/// Poll a JSON endpoint until `pred` accepts the body (streaming usage is
/// recorded when the server-side scanner settles, which can trail the client's
/// EOF by a poll cycle). Returns the last body either way; assertions on it
/// then produce a useful failure message.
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

/// (a) /throughput buckets are populated after proxied requests: subscription
/// tokens land in a minute-aligned bucket and the totals are consistent.
#[tokio::test]
async fn test_throughput_buckets_populated_after_proxied_requests() {
    let caps = Captures::default();
    let upstream = TestServer::start(make_usage_upstream(caps.clone(), "claude-fable-5")).await;
    let (app, _, _) = create_app_with_state(
        monitor_v2_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    for _ in 0..2 {
        let resp = client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let _ = resp.bytes().await.unwrap();
    }

    let body = poll_json_until(&client, &format!("{}/throughput", proxy.url()), |b| {
        b["totals"]["reqs"].as_u64() == Some(2)
    })
    .await;

    assert_eq!(body["pool"], "claude");
    assert_eq!(body["bucket_secs"], 60);
    assert_eq!(body["window_secs"], 3_600);

    let buckets = body["buckets"].as_array().unwrap();
    assert!(!buckets.is_empty(), "expected populated buckets: {body}");
    for bucket in buckets {
        let ts = bucket["ts"].as_u64().unwrap();
        assert_eq!(ts % 60, 0, "bucket ts must be minute-aligned, got {ts}");
    }

    // Subscription tokens (11 in / 7 out per request), nothing on the paid lane.
    let totals = &body["totals"];
    assert_eq!(totals["reqs"], 2);
    assert_eq!(totals["sub_in"], 22);
    assert_eq!(totals["sub_out"], 14);
    assert_eq!(totals["paid_in"], 0);
    assert_eq!(totals["paid_out"], 0);
    assert_eq!(totals["paid_reqs"], 0);
    assert_eq!(totals["warm_paid_reqs"], 0);
    assert_eq!(totals["paid_usd"], 0.0);
    assert!(totals["attempts"].as_u64().unwrap() >= 2);
    assert_eq!(totals["n429"], 0);
    assert_eq!(totals["client_errors"], 0);
    // Non-streaming TTFB is measured (clamped to >= 1ms) on every request.
    assert!(totals["ttfb_p50_ms"].as_u64().unwrap() > 0);

    // Totals are the sum of the returned buckets.
    let sum_sub_in: u64 = buckets.iter().map(|b| b["sub_in"].as_u64().unwrap()).sum();
    let sum_reqs: u64 = buckets.iter().map(|b| b["reqs"].as_u64().unwrap()).sum();
    assert_eq!(sum_sub_in, 22);
    assert_eq!(sum_reqs, 2);

    // Named windows parse; garbage is rejected.
    let resp = client
        .get(format!("{}/throughput?window=15m", proxy.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap()["window_secs"],
        900
    );
    let resp = client
        .get(format!("{}/throughput?window=eternity", proxy.url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

/// (b) /sessions groups by x-throttle-trace + x-claude-code-session-id and flags
/// downgrades when the upstream serves a different model (message_start) than
/// the client requested.
#[tokio::test]
async fn test_sessions_groups_by_session_header_and_detects_downgrade() {
    let caps = Captures::default();
    let upstream = TestServer::start(make_downgrade_streaming_upstream(
        caps.clone(),
        "claude-opus-4-8",
    ))
    .await;
    let (app, _, _) = create_app_with_state(
        monitor_v2_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let trace = "host/worktree/sess-1/agent-a";
    let session_id = "0e2f4a6c-sess-uuid-1";
    for i in 0..2 {
        let resp = client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .header("x-throttle-trace", trace)
            .header("x-claude-code-session-id", session_id)
            .body(format!(
                r#"{{"model":"claude-fable-5","max_tokens":8,"stream":true,"messages":[{{"role":"user","content":"turn {i}"}}]}}"#
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        // Consume the SSE stream so the usage scanner settles.
        let _ = resp.bytes().await.unwrap();
    }

    let body = poll_json_until(&client, &format!("{}/sessions", proxy.url()), |b| {
        b["sessions"][0]["req_count"].as_u64() == Some(2)
    })
    .await;

    assert_eq!(body["pool"], "claude");
    assert!(body["now_ms"].as_u64().unwrap() > 0);
    let sessions = body["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "both requests share one session: {body}");
    let row = &sessions[0];
    assert_eq!(row["session_id"], session_id);
    assert_eq!(row["trace"], trace);
    assert_eq!(row["req_count"], 2);
    assert_eq!(row["account"], "test");
    // Requested vs served: the upstream answered with an opus model.
    assert_eq!(row["requested_model"], "claude-fable-5");
    assert_eq!(row["model"], "claude-opus-4-8");
    assert_eq!(
        row["downgraded_5m"], 2,
        "both fresh rows are downgrades: {row}"
    );
    // Token accounting from the SSE usage events (11 in / 7 out per request).
    assert_eq!(row["input_tokens"], 22);
    assert_eq!(row["output_tokens"], 14);
    assert!(row["tok_per_min"].as_f64().unwrap() > 0.0);
    assert_eq!(row["paid_count"], 0);
    assert_eq!(row["classifier_count"], 0);
    assert!(row["first_ts_ms"].as_u64().unwrap() > 0);
    assert!(row["last_ts_ms"].as_u64().unwrap() >= row["first_ts_ms"].as_u64().unwrap());

    // A request with different identity headers lands in its own group.
    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", "host/worktree/sess-2/agent-b")
        .header("x-claude-code-session-id", "other-session-uuid")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await.unwrap();

    let body = poll_json_until(&client, &format!("{}/sessions", proxy.url()), |b| {
        b["sessions"].as_array().is_some_and(|s| s.len() == 2)
    })
    .await;
    assert_eq!(body["sessions"].as_array().unwrap().len(), 2);
}

/// (c) /status carries the monitor-v2 blocks: per-account capacity, top-level
/// budgets and overflow, and classifier.outcomes with all labels.
#[tokio::test]
async fn test_status_has_capacity_budgets_overflow_and_classifier_outcomes() {
    let (proxy, _up, _caps, client) = setup(false, 200).await;
    let body: serde_json::Value = client
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Per-account capacity: subscription account gets the config defaults
    // (uncalibrated) and the fixed window lengths.
    let capacity = &body["accounts"][0]["capacity"];
    assert!(
        capacity.is_object(),
        "account must carry a capacity block: {body}"
    );
    assert!(capacity["est_cap_5h"].as_f64().unwrap() > 0.0);
    assert!(capacity["est_cap_7d"].as_f64().unwrap() > 0.0);
    assert_eq!(capacity["calibrated_5h"], false);
    assert_eq!(capacity["calibrated_7d"], false);
    assert_eq!(capacity["window_secs_5h"], 18_000);
    assert_eq!(capacity["window_secs_7d"], 604_800);

    // Top-level budgets from config defaults.
    let budgets = &body["budgets"];
    assert!(budgets["client_errors_per_hour"].is_number());
    assert!(budgets["upstream_429_rate"].is_number());
    assert!(budgets["queue_timeouts_per_hour"].is_number());

    // Top-level overflow lane summary (disabled in this fixture).
    let overflow = &body["overflow"];
    assert_eq!(overflow["enabled"], false);
    assert!(overflow["daily_budget_usd"].is_number());
    assert!(overflow["spend_today_usd"].is_number());
    assert!(overflow["reserved_today_usd"].is_number());
    assert!(overflow.as_object().unwrap().contains_key("account"));

    // classifier.outcomes: every label present, numeric.
    let outcomes = body["classifier"]["outcomes"].as_object().unwrap();
    for label in [
        "allow_with_advice",
        "allow_no_advice",
        "allow_invalid_advice",
        "allow_timeout",
        "allow_upstream_unavailable",
        "allow_circuit_open",
        "allow_budget_unavailable",
        "allow_classifier_saturated",
    ] {
        assert!(
            outcomes.get(label).is_some_and(|v| v.is_u64()),
            "classifier.outcomes missing label {label}: {outcomes:?}"
        );
    }
}

/// (d) The RequestLog wire format (via /status recent_requests) carries
/// requested_model, session_id, and paid.
#[tokio::test]
async fn test_request_log_wire_carries_requested_model_session_id_and_paid() {
    let caps = Captures::default();
    let upstream = TestServer::start(make_usage_upstream(caps.clone(), "claude-fable-5")).await;
    let (app, _, _) = create_app_with_state(
        monitor_v2_cfg(upstream.url()),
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
        .header("x-claude-code-session-id", "wire-session-id")
        .header("x-claude-code-agent-id", "agent-42")
        .header("x-claude-code-parent-agent-id", "agent-root")
        .body(r#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let body = poll_json_until(&client, &format!("{}/status", proxy.url()), |b| {
        b["recent_requests"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    })
    .await;

    let log = &body["recent_requests"][0];
    assert_eq!(log["requested_model"], "claude-fable-5");
    assert_eq!(log["session_id"], "wire-session-id");
    assert_eq!(log["agent_id"], "agent-42");
    assert_eq!(log["parent_agent_id"], "agent-root");
    assert_eq!(log["paid"], false);
    assert_eq!(log["trace"], "host/wt/sess/agent");
    assert_eq!(log["model"], "claude-fable-5");
    assert_eq!(log["input_tokens"], 11);
    assert_eq!(log["output_tokens"], 7);
    assert!(log["ttfb_ms"].as_u64().unwrap() > 0);
}

/// (e) client-visible errors (AllAccountsUnavailable) surface as
/// client_errors in the /throughput totals.
#[tokio::test]
async fn test_client_errors_surface_in_throughput_totals() {
    // Every account 429s upstream; shrink the parking budget so the proxy
    // gives up quickly and returns its graceful client-visible 429.
    let caps = Captures::default();
    let upstream = TestServer::start(make_mock_upstream(caps.clone(), false, 429)).await;

    let mut pools = throttle::config::PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 1_500;
    pools.codex.traffic_control.queue_wait_ms = 1_500;

    let mut cfg = monitor_v2_cfg(upstream.url());
    cfg.server.request_timeout_secs = 1;
    cfg.server.max_startup_wait_ms = 0;
    cfg.server.routing_strategy = RoutingStrategy::Carousel;
    cfg.pools = pools;

    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429, "all accounts exhausted → graceful 429");

    let body = poll_json_until(&client, &format!("{}/throughput", proxy.url()), |b| {
        b["totals"]["client_errors"]
            .as_u64()
            .is_some_and(|n| n >= 1)
    })
    .await;
    let totals = &body["totals"];
    assert!(
        totals["client_errors"].as_u64().unwrap() >= 1,
        "client-visible 429 must be counted: {body}"
    );
    // The upstream 429s that caused it are also on the wire.
    assert!(totals["attempts"].as_u64().unwrap() >= 1);
    assert!(totals["n429"].as_u64().unwrap() >= 1);
    // Nothing completed, so no tokens were recorded.
    assert_eq!(totals["reqs"], 0);
    assert_eq!(totals["sub_in"], 0);
}

// ---------------------------------------------------------------------------
// Live test — skipped unless ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN set
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_live_api() {
    // Accepts either an OAuth token (Claude Code) or API key
    let token = if let Ok(t) = std::env::var("CLAUDE_CODE_OAUTH_TOKEN") {
        t
    } else if let Ok(k) = std::env::var("ANTHROPIC_API_KEY") {
        k
    } else {
        eprintln!("CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY not set — skipping");
        return;
    };

    let credential = Credential::Oauth(OAuthCredential {
        email: None,
        access_token: token.clone(),
        refresh_token: String::new(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    });

    let cfg = Config {
        server: ServerConfig {
            upstream_url: "https://api.anthropic.com".into(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: "live".into(),
            plan_type: "pro".into(),
            provider: Provider::default(),
            credential: Some(credential),
            broker_lease: None,
            upstream_url: None,
            model: None,
        }],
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
    };

    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = Client::new();

    let resp = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
        .json(&json!({
            "model": "claude-haiku-4-5-20251001",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "Reply with exactly: OK"}]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status().as_u16(),
        200,
        "body: {}",
        resp.text().await.unwrap()
    );
}
