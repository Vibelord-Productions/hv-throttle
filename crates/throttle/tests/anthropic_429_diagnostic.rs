//! Request-scoped Anthropic 429 diagnostics through the real HTTP serve loop.
//!
//! These are synthetic loopback fixtures, not provider probes or evidence that
//! the underlying cause of a live Claude 429 has been repaired. Only the final
//! local exhaustion body's bounded diagnostic may change: local retry policy,
//! attempt accounting, cooldown authority, and money ownership must not.
//!
//! The independent JSON constants below deliberately do not call the diagnostic
//! parser or local-error renderer under test. The positive message assertion is
//! the intended pre-repair failure. Register this target with sqlite + heavy.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, PoolsConfig, RoutingStrategy, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::state::StateStore;

const MODEL: &str = "claude-sonnet-4-6";
const ACCOUNT_A: &str = "diagnostic-account-a";
const ACCOUNT_B: &str = "diagnostic-account-b";
// Deliberately synthetic, safe-identifier-shaped values: a secret in error.code
// must be refused for secret containment, not merely identifier punctuation.
const ACCESS_A: &str = "diagnostic_access_sentinel_a";
const ACCESS_B: &str = "diagnostic_access_sentinel_b";
const REFRESH: &str = "diagnostic_refresh_sentinel";
const ID_TOKEN: &str = "diagnostic_id_sentinel";
const CLIENT_KEY: &str = "diagnostic_client_sentinel";
const GENERIC_LOCAL_BODY: &str = r#"{"type":"error","error":{"type":"rate_limit_error","message":"pool capacity temporarily unavailable; retry shortly"}}"#;
const PROVIDER_DIAGNOSTIC: &str = r#"{"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429","code":"synthetic_rate_limit"}}"#;
const MESSAGE_ONLY_DIAGNOSTIC: &str =
    r#"{"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429"}}"#;
const SUCCESS_BODY: &str = r#"{"id":"msg_diagnostic_success","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"success-after-429"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"output_tokens":1}}"#;

struct TestServer {
    addr: SocketAddr,
    _shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Self {
            addr,
            _shutdown: shutdown,
            task,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct CapturedRequest {
    authorization: String,
    client_key_forwarded: bool,
    path: String,
    body: Value,
}

#[derive(Clone, Default)]
struct Captures(Arc<Mutex<Vec<CapturedRequest>>>);

impl Captures {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn get(&self, index: usize) -> CapturedRequest {
        self.0.lock().unwrap()[index].clone()
    }
}

type Responder = Arc<dyn Fn(&CapturedRequest, usize) -> Response + Send + Sync>;

fn programmable_upstream(captures: Captures, responder: Responder) -> Router {
    Router::new().route(
        "/v1/messages",
        post(move |request: Request| {
            let captures = captures.clone();
            let responder = responder.clone();
            async move {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
                let captured = CapturedRequest {
                    authorization: parts
                        .headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned(),
                    client_key_forwarded: parts
                        .headers
                        .values()
                        .any(|value| value.as_bytes() == CLIENT_KEY.as_bytes()),
                    path: parts.uri.path().to_owned(),
                    body: serde_json::from_slice(&body).unwrap(),
                };
                let index = {
                    let mut entries = captures.0.lock().unwrap();
                    let index = entries.len();
                    entries.push(captured.clone());
                    index
                };
                responder(&captured, index)
            }
        }),
    )
}

fn oauth_account(name: &str, access: &str) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        plan_type: "max".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: access.into(),
            refresh_token: REFRESH.into(),
            expires_at: u64::MAX / 2,
            id_token: Some(ID_TOKEN.into()),
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
        team_id: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
    }
}

fn api_account(name: &str, key: &str) -> AccountConfig {
    let mut account = oauth_account(name, key);
    account.provider = Provider::AnthropicApi;
    account.plan_type = "api-overflow".into();
    account.credential = Some(Credential::Apikey { key: key.into() });
    account
}

fn base_cfg(upstream: String, accounts: Vec<AccountConfig>, attempts: usize) -> Config {
    let mut pools = PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 200;
    pools.claude.traffic_control.max_upstream_attempts = attempts;
    pools.kimi.traffic_control.queue_wait_ms = 200;
    pools.kimi.traffic_control.max_upstream_attempts = attempts;
    Config {
        server: ServerConfig {
            upstream_url: upstream,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Carousel,
            remote_key: Some(CLIENT_KEY.into()),
            request_timeout_secs: 2,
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

fn provider_429(body: impl Into<Body>) -> Response {
    Response::builder()
        .status(429)
        .header("content-type", "application/json")
        .header("retry-after", "600")
        .header("request-id", "upstream-request-id-must-not-escape")
        .header("x-provider-private", "upstream-private-header")
        .header("set-cookie", "upstream-cookie=must-not-escape")
        .header("anthropic-ratelimit-unified-5h-status", "allowed")
        .header("anthropic-ratelimit-unified-5h-utilization", "0.10")
        .header("anthropic-ratelimit-unified-7d-status", "allowed")
        .header("anthropic-ratelimit-unified-7d-utilization", "0.20")
        .body(body.into())
        .unwrap()
}

fn fixed_429(body: impl Into<Vec<u8>>) -> Responder {
    let body = Bytes::from(body.into());
    Arc::new(move |_, _| provider_429(body.clone()))
}

struct Harness {
    _upstream: TestServer,
    proxy: TestServer,
    client: Client,
    state: StateStore,
    captures: Captures,
}

impl Harness {
    async fn start(
        accounts: Vec<AccountConfig>,
        attempts: usize,
        responder: Responder,
        configure: impl FnOnce(&mut Config, &StateStore),
    ) -> Self {
        let captures = Captures::default();
        let upstream = TestServer::start(programmable_upstream(captures.clone(), responder)).await;
        let mut config = base_cfg(upstream.url(), accounts, attempts);
        let state = StateStore::new_empty();
        configure(&mut config, &state);
        let (app, _, _) = create_app_with_state(config, state.clone(), None).unwrap();
        Self {
            _upstream: upstream,
            proxy: TestServer::start(app).await,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            state,
            captures,
        }
    }

    async fn single(body: impl Into<Vec<u8>>) -> Self {
        Self::start(
            vec![oauth_account(ACCOUNT_A, ACCESS_A)],
            1,
            fixed_429(body),
            |_, _| {},
        )
        .await
    }

    async fn post_body(&self, body: Value) -> ClientReply {
        let response = self
            .client
            .post(format!("{}/v1/messages", self.proxy.url()))
            .header("x-api-key", CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response.bytes().await.unwrap();
        ClientReply {
            status,
            headers,
            body,
        }
    }

    async fn post(&self) -> ClientReply {
        self.post_body(json!({
            "model": MODEL,
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "synthetic diagnostic fixture"}]
        }))
        .await
    }
}

struct ClientReply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Bytes,
}

impl ClientReply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("client response must be JSON")
    }

    fn assert_local_429(&self, expected: &str, retry_after: Option<u64>) {
        assert_eq!(self.status, 429);
        let actual_retry = self
            .headers
            .get("retry-after")
            .expect("local exhaustion retains Retry-After")
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        if let Some(expected_retry) = retry_after {
            assert_eq!(
                actual_retry, expected_retry,
                "local retry authority changed"
            );
        } else {
            assert!((1..=30).contains(&actual_retry));
        }
        assert_ne!(actual_retry, 600, "do not relay the provider retry hint");
        assert_eq!(
            self.headers
                .get("x-should-retry")
                .expect("local exhaustion carries the x-should-retry override")
                .to_str()
                .unwrap(),
            "true",
            "local capacity refusals are retryable by definition"
        );
        assert_eq!(self.headers["content-type"], "application/json");
        for name in ["request-id", "x-provider-private", "set-cookie"] {
            assert!(!self.headers.contains_key(name), "relayed upstream {name}");
        }
        let expected: Value = serde_json::from_str(expected).unwrap();
        // Keep this before the complete-envelope assertion: removing diagnostic
        // serve wiring must fail on the missing provider message, not startup.
        assert_eq!(
            self.json()["error"]["message"],
            expected["error"]["message"]
        );
        assert_eq!(
            self.json(),
            expected,
            "only the selected error fields may escape"
        );
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn assert_model_cooled(state: &StateStore, name: &str, family: &str) {
    let accounts = state.account_states();
    let account = accounts
        .get(name)
        .expect("attempt must leave account state");
    assert!(account.model_cooldown_until_ms[family] > now_ms());
    assert_eq!(
        account.cooldown_until_ms, 0,
        "429 is not an account-wide bench"
    );
    assert!(!account.auth_failed);
    assert!(!account.disabled);
}

fn assert_traffic(
    state: &StateStore,
    pool: &str,
    attempts: u64,
    upstream_429s: u64,
    client_errors: u64,
) {
    let buckets = state.throughput_window(pool, 3600);
    assert_eq!(buckets.iter().map(|b| b.attempts).sum::<u64>(), attempts);
    assert_eq!(buckets.iter().map(|b| b.n429).sum::<u64>(), upstream_429s);
    assert_eq!(
        buckets.iter().map(|b| b.client_errors).sum::<u64>(),
        client_errors
    );
    assert_eq!(buckets.iter().map(|b| b.paid_reqs).sum::<u64>(), 0);
    assert_eq!(buckets.iter().map(|b| b.paid_usd).sum::<f64>(), 0.0);
}

fn assert_two_accounts(harness: &Harness) {
    assert_eq!(harness.captures.len(), 2);
    assert_eq!(
        harness.captures.get(0).authorization,
        format!("Bearer {ACCESS_A}")
    );
    assert_eq!(
        harness.captures.get(1).authorization,
        format!("Bearer {ACCESS_B}")
    );
}

#[tokio::test]
async fn diagnostic_native_429_preserves_message_code_and_local_policy() {
    let upstream_body = json!({
        "type": "error",
        "error": {
            "type": "rate_limit_error",
            "message": "diagnostic-429",
            "code": "synthetic_rate_limit",
            "details": {"quota_exhausted": true, "private": "not-for-client"}
        },
        "request_id": "upstream-body-request-id",
        "account": "upstream-body-account",
        "payload": {"messages": ["upstream-body-payload"]}
    });
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        1,
        fixed_429(serde_json::to_vec(&upstream_body).unwrap()),
        |_, state| {
            // Nonzero, unrelated paid liabilities make accidental cleanup or
            // cross-account settlement observable rather than an all-zero gate.
            let spent = state.reserve_budget("unrelated-paid", 0.5, 10.0).unwrap();
            let settlement = state.complete_budget_reservation(&spent, None).unwrap();
            assert_eq!(settlement.cost_usd, 0.5);
            state.reserve_budget("unrelated-paid", 0.25, 10.0).unwrap();
        },
    )
    .await;

    let reply = harness.post().await;
    reply.assert_local_429(PROVIDER_DIAGNOSTIC, Some(5));
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    assert_eq!(request.path, "/v1/messages");
    assert_eq!(request.body["model"], MODEL);
    assert_eq!(request.authorization, format!("Bearer {ACCESS_A}"));
    assert!(!request.client_key_forwarded);
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
    let limits = harness.state.rate_limit_snapshot();
    let limits = limits.get(ACCOUNT_A).unwrap();
    assert_eq!(limits.utilization_5h, Some(0.10));
    assert_eq!(limits.utilization_7d, Some(0.20));
    assert!(!harness.state.is_exhausted(ACCOUNT_A));
    assert_eq!(harness.state.account_spend_today_usd(ACCOUNT_A), 0.0);
    assert_eq!(harness.state.reserved_today_usd(ACCOUNT_A), 0.0);
    assert_eq!(harness.state.account_spend_today_usd("unrelated-paid"), 0.5);
    assert_eq!(harness.state.reserved_today_usd("unrelated-paid"), 0.25);
    assert_traffic(&harness.state, "claude", 1, 1, 1);
}

// Regression pinned here: OpenCode V2 classifies a quota-phrased 429 as fatal
// QuotaExceeded (no retry, fail the run) unless the `x-should-retry: true`
// header overrides that classification. The one quota-phrased message shape
// shaped to survive into a locally minted 429 is a provider 429 diagnostic
// preserved through the real capture -> render path
// (anthropic_refusal::capture -> AllAccountsUnavailableWithProvider ->
// unavailable_response): the local response must carry the override AND
// return the diagnostic body byte-unchanged, quota phrasing intact. A purely
// local refusal never bears quota phrasing (GENERIC_LOCAL_BODY), so the only
// live path that can emit the fatal classification trigger is this one.
// The extended assert_local_429 also pins the local Retry-After (Some(5),
// never the upstream 600) alongside the override.
#[tokio::test]
async fn diagnostic_quota_phrased_429_still_carries_x_should_retry() {
    const QUOTA_PHRASED: &str = r#"{"type":"error","error":{"type":"rate_limit_error","message":"Usage limit reached. Please wait before trying again."}}"#;
    let upstream_body = json!({
        "type": "error",
        "error": {
            "type": "rate_limit_error",
            "message": "Usage limit reached. Please wait before trying again.",
            "details": {"quota_exhausted": true, "private": "not-for-client"}
        },
        "request_id": "upstream-body-request-id",
        "account": "upstream-body-account",
        "payload": {"messages": ["upstream-body-payload"]}
    });
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        1,
        fixed_429(serde_json::to_vec(&upstream_body).unwrap()),
        |_, _| {},
    )
    .await;

    let reply = harness.post().await;
    // Pins all three at once: status 429, local Retry-After (5, never the
    // upstream 600 sent by provider_429), x-should-retry == "true", and the
    // exact body == the quota-phrased diagnostic (no `code`: the upstream
    // sent none). If unavailable_response dropped the override, or the
    // diagnostic render rewrote the message to dodge the quota phrasing,
    // this reds.
    reply.assert_local_429(QUOTA_PHRASED, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_eq!(harness.captures.get(0).path, "/v1/messages");
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
    assert_traffic(&harness.state, "claude", 1, 1, 1);
}

#[tokio::test]
async fn diagnostic_anthropic_api_uses_the_same_bounded_projection() {
    let harness = Harness::start(
        vec![api_account(ACCOUNT_A, ACCESS_A)],
        1,
        fixed_429(PROVIDER_DIAGNOSTIC),
        |_, _| {},
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(PROVIDER_DIAGNOSTIC, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_eq!(
        harness.captures.get(0).authorization,
        format!("Bearer {ACCESS_A}")
    );
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
}

#[tokio::test]
async fn diagnostic_optional_code_projections_and_message_only_are_exact() {
    for body in [
        json!({"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429","code":"synthetic_rate_limit"}}),
        json!({"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429","details":{"error_code":"synthetic_rate_limit","unused":"drop-me"}}}),
        json!({"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429","error_code":"synthetic_rate_limit"}}),
        json!({"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429"},"error_code":"synthetic_rate_limit"}),
        json!({"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-429","code":"synthetic_rate_limit","details":{"error_code":"synthetic_rate_limit"},"error_code":"synthetic_rate_limit"},"error_code":"synthetic_rate_limit"}),
    ] {
        let harness = Harness::single(serde_json::to_vec(&body).unwrap()).await;
        harness
            .post()
            .await
            .assert_local_429(PROVIDER_DIAGNOSTIC, Some(5));
        assert_eq!(harness.captures.len(), 1);
    }
    let harness = Harness::single(MESSAGE_ONLY_DIAGNOSTIC).await;
    harness
        .post()
        .await
        .assert_local_429(MESSAGE_ONLY_DIAGNOSTIC, Some(5));
    assert_eq!(harness.captures.len(), 1);
}

#[tokio::test]
async fn diagnostic_fresh_local_refusal_has_no_upstream_evidence() {
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        1,
        fixed_429(PROVIDER_DIAGNOSTIC),
        |_, state| state.set_cooldown(ACCOUNT_A, 60_000),
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(30));
    assert_eq!(harness.captures.len(), 0);
    assert_traffic(&harness.state, "claude", 0, 0, 1);
}

#[tokio::test]
async fn diagnostic_second_incoming_request_cannot_reuse_the_first_refusal() {
    let harness = Harness::single(PROVIDER_DIAGNOSTIC).await;
    harness
        .post()
        .await
        .assert_local_429(PROVIDER_DIAGNOSTIC, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");

    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, None);
    assert_eq!(
        harness.captures.len(),
        1,
        "second request must not dispatch"
    );
    assert_traffic(&harness.state, "claude", 1, 1, 2);
}

#[tokio::test]
async fn diagnostic_malformed_missing_control_and_wrong_type_bodies_stay_generic() {
    let mut invalid = vec![
        b"not-json".to_vec(),
        b"{\"type\":\"error\",\"error\":".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        b"\xff".to_vec(),
        br#"{"type":"error","error":{"type":"rate_limit_error"}}"#.to_vec(),
        br#"{"type":"error","error":{"type":"rate_limit_error","message":""}}"#.to_vec(),
        br#"{"type":"error","error":{"type":"rate_limit_error","message":[]}}"#.to_vec(),
        br#"{"type":"error","error":[]}"#.to_vec(),
        br#"{"type":"error","error":{"type":[],"message":"diagnostic-429"}}"#.to_vec(),
        br#"{"type":"message","error":{"type":"rate_limit_error","message":"diagnostic-429"}}"#
            .to_vec(),
        br#"{"type":"error","error":{"type":"rate limit error","message":"diagnostic-429"}}"#
            .to_vec(),
    ];
    for control in ['\0', '\u{0008}', '\u{001b}', '\u{007f}'] {
        invalid.push(
            serde_json::to_vec(&json!({
                "type": "error",
                "error": {"type": "rate_limit_error", "message": format!("before{control}after")}
            }))
            .unwrap(),
        );
    }
    invalid.push(
        serde_json::to_vec(&json!({
            "type": "error",
            "error": {"type": "x".repeat(65), "message": "diagnostic-429"}
        }))
        .unwrap(),
    );
    for body in invalid {
        let harness = Harness::single(body).await;
        harness
            .post()
            .await
            .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
        assert_eq!(harness.captures.len(), 1);
        assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
        assert_traffic(&harness.state, "claude", 1, 1, 1);
    }
}

#[tokio::test]
async fn diagnostic_conflicting_codes_refuse_the_whole_diagnostic() {
    for conflict in [
        json!({"details":{"error_code":"different_code"}}),
        json!({"error_code":"different_code"}),
    ] {
        let mut body: Value = serde_json::from_str(PROVIDER_DIAGNOSTIC).unwrap();
        body["error"]
            .as_object_mut()
            .unwrap()
            .extend(conflict.as_object().unwrap().clone());
        let harness = Harness::single(serde_json::to_vec(&body).unwrap()).await;
        harness
            .post()
            .await
            .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
        assert_eq!(harness.captures.len(), 1);
    }
    let mut body: Value = serde_json::from_str(PROVIDER_DIAGNOSTIC).unwrap();
    body["error_code"] = json!("different_code");
    let harness = Harness::single(serde_json::to_vec(&body).unwrap()).await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_eq!(harness.captures.len(), 1);
}

#[tokio::test]
async fn diagnostic_message_limit_is_bytes_not_characters() {
    for message in ["x".repeat(4096), "é".repeat(2048)] {
        assert_eq!(message.len(), 4096);
        let body = json!({"type":"error","error":{"type":"rate_limit_error","message":message}});
        let raw = serde_json::to_string(&body).unwrap();
        let harness = Harness::single(raw.clone()).await;
        harness.post().await.assert_local_429(&raw, Some(5));
        assert_eq!(harness.captures.len(), 1);
    }
    for message in ["x".repeat(4097), "é".repeat(2049)] {
        let body = json!({"type":"error","error":{"type":"rate_limit_error","message":message}});
        let harness = Harness::single(serde_json::to_vec(&body).unwrap()).await;
        harness
            .post()
            .await
            .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
        assert_eq!(harness.captures.len(), 1);
    }
}

#[tokio::test]
async fn diagnostic_body_cap_accepts_8192_and_refuses_8193_bytes() {
    // Both are syntactically valid JSON with a short admissible message; only
    // the input-byte bound distinguishes them, not message length or parsing.
    for (length, expected) in [(8192, PROVIDER_DIAGNOSTIC), (8193, GENERIC_LOCAL_BODY)] {
        let mut body = PROVIDER_DIAGNOSTIC.as_bytes().to_vec();
        body.resize(length, b' ');
        let harness = Harness::single(body).await;
        harness.post().await.assert_local_429(expected, Some(5));
        assert_eq!(harness.captures.len(), 1);
        assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
        assert_traffic(&harness.state, "claude", 1, 1, 1);
    }
}

#[tokio::test]
async fn diagnostic_chunked_body_cannot_bypass_the_input_cap() {
    let mut oversized = PROVIDER_DIAGNOSTIC.as_bytes().to_vec();
    oversized.resize(8193, b' ');
    let oversized = Bytes::from(oversized);
    let responder: Responder = Arc::new(move |_, _| {
        provider_429(Body::from_stream(futures_util::stream::iter([
            Ok::<_, std::io::Error>(oversized.slice(..4096)),
            Ok(oversized.slice(4096..)),
        ])))
    });
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        1,
        responder,
        |_, _| {},
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
    assert_traffic(&harness.state, "claude", 1, 1, 1);
}

#[tokio::test]
async fn diagnostic_actual_selected_and_client_credentials_never_escape() {
    for secret in [ACCESS_A, REFRESH, ID_TOKEN, CLIENT_KEY] {
        for field in ["message", "type", "code", "ignored_metadata"] {
            let mut body: Value = serde_json::from_str(PROVIDER_DIAGNOSTIC).unwrap();
            if field == "ignored_metadata" {
                body[field] = json!({"nested": [secret]});
            } else if field == "message" {
                body["error"][field] = json!(format!("diagnostic-429 echoes {secret} here"));
            } else {
                body["error"][field] = json!(secret);
            }
            let harness = Harness::single(serde_json::to_vec(&body).unwrap()).await;
            let reply = harness.post().await;
            reply.assert_local_429(GENERIC_LOCAL_BODY, Some(5));
            assert!(!String::from_utf8_lossy(&reply.body).contains(secret));
            assert_eq!(harness.captures.len(), 1);
            assert!(!harness.captures.get(0).client_key_forwarded);
            assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
            assert_traffic(&harness.state, "claude", 1, 1, 1);
        }
    }
}

#[tokio::test]
async fn diagnostic_latest_eligible_429_wins_within_one_request() {
    const LATEST: &str = r#"{"type":"error","error":{"type":"rate_limit_error","message":"diagnostic-latest","code":"latest_rate_limit"}}"#;
    let responder: Responder = Arc::new(|_, index| {
        provider_429(if index == 0 {
            PROVIDER_DIAGNOSTIC
        } else {
            LATEST
        })
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    harness.post().await.assert_local_429(LATEST, Some(5));
    assert_two_accounts(&harness);
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
    assert_model_cooled(&harness.state, ACCOUNT_B, "sonnet");
    assert_traffic(&harness.state, "claude", 2, 2, 1);
}

#[tokio::test]
async fn diagnostic_latest_invalid_429_invalidates_an_earlier_valid_diagnostic() {
    let responder: Responder = Arc::new(|_, index| {
        provider_429(if index == 0 {
            PROVIDER_DIAGNOSTIC
        } else {
            "not-json"
        })
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_two_accounts(&harness);
    assert_traffic(&harness.state, "claude", 2, 2, 1);
}

#[tokio::test]
async fn diagnostic_later_529_invalidates_an_earlier_429_before_exhaustion() {
    let responder: Responder = Arc::new(|_, index| {
        if index == 0 {
            provider_429(PROVIDER_DIAGNOSTIC)
        } else {
            Response::builder()
                .status(529)
                .body(Body::from(r#"{"type":"error","error":{"type":"overloaded_error","message":"later overload"}}"#))
                .unwrap()
        }
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_two_accounts(&harness);
    assert_traffic(&harness.state, "claude", 2, 1, 1);
    assert_eq!(
        harness
            .state
            .throughput_window("claude", 3600)
            .iter()
            .map(|b| b.n5xx)
            .sum::<u64>(),
        1
    );
}

/// BEY-7179 (WP-1): a replay-safe request no longer returns an upstream 503
/// verbatim. The 503 benches only B's model family (its Retry-After of 17 s
/// honoured), the request rotates, the attempt budget ends it, and the local
/// exhaustion body still cannot resurrect A's earlier 429 diagnostic.
#[tokio::test]
async fn diagnostic_later_503_rotates_and_cannot_resurrect_an_earlier_429() {
    const LATER: &str =
        r#"{"type":"error","error":{"type":"api_error","message":"later service unavailable"}}"#;
    let responder: Responder = Arc::new(|_, index| {
        if index == 0 {
            provider_429(PROVIDER_DIAGNOSTIC)
        } else {
            Response::builder()
                .status(503)
                .header("content-type", "application/json")
                .header("retry-after", "17")
                .body(Body::from(LATER))
                .unwrap()
        }
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    let reply = harness.post().await;
    assert!(
        !String::from_utf8_lossy(&reply.body).contains("later service unavailable"),
        "the replay-safe request's 503 is not relayed"
    );
    reply.assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_two_accounts(&harness);
    assert_traffic(&harness.state, "claude", 2, 1, 1);
    assert_eq!(
        harness
            .state
            .throughput_window("claude", 3600)
            .iter()
            .map(|b| b.n5xx)
            .sum::<u64>(),
        1
    );
    assert_model_cooled(&harness.state, ACCOUNT_B, "sonnet");
    assert!(
        harness.state.account_states()[ACCOUNT_B].model_cooldown_until_ms["sonnet"]
            >= now_ms() + 15_000,
        "the provider's 17 s Retry-After bounds B's family bench"
    );
}

#[tokio::test]
async fn diagnostic_later_api_key_401_cannot_resurrect_an_earlier_429() {
    // Native OAuth 401 handling refreshes externally. Use a static-key sibling
    // instead: the existing 401 classifier cools it without any refresh I/O,
    // then the unchanged attempt-budget tail returns a generic local 429.
    let responder: Responder = Arc::new(|_, index| {
        if index == 0 {
            provider_429(PROVIDER_DIAGNOSTIC)
        } else {
            Response::builder()
                .status(401)
                .body(Body::from(r#"{"type":"error","error":{"type":"authentication_error","message":"synthetic rejected key"}}"#))
                .unwrap()
        }
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            api_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_two_accounts(&harness);
    assert!(harness.state.account_states()[ACCOUNT_B].cooldown_until_ms > now_ms());
    assert_traffic(&harness.state, "claude", 2, 1, 1);
}

/// BEY-7179 (WP-1): a transport failure before response headers no longer
/// answers a bare 502. The replay-safe request benches B's family, rotates
/// within the attempt budget, and ends in the generic local 429 that cannot
/// resurrect A's earlier diagnostic.
#[tokio::test]
async fn diagnostic_later_transport_failure_rotates_and_cannot_resurrect_an_earlier_429() {
    let mut unavailable = oauth_account(ACCOUNT_B, ACCESS_B);
    // Port zero cannot be a listening peer; no provider or external address is
    // consulted, and there is no ephemeral-port-release/rebind race.
    unavailable.upstream_url = Some("http://127.0.0.1:0".into());
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A), unavailable],
        2,
        fixed_429(PROVIDER_DIAGNOSTIC),
        |_, _| {},
    )
    .await;
    let reply = harness.post().await;
    assert!(!String::from_utf8_lossy(&reply.body).contains("diagnostic-429"));
    reply.assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_model_cooled(&harness.state, ACCOUNT_B, "sonnet");
    let attempts: u64 = harness
        .state
        .throughput_window("claude", 3600)
        .iter()
        .map(|b| b.attempts)
        .sum();
    assert_eq!(attempts, 2);
}

#[tokio::test]
async fn diagnostic_success_after_429_is_byte_unchanged() {
    let responder: Responder = Arc::new(|_, index| {
        if index == 0 {
            provider_429(PROVIDER_DIAGNOSTIC)
        } else {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Body::from(SUCCESS_BODY))
                .unwrap()
        }
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    let reply = harness.post().await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body.as_ref(), SUCCESS_BODY.as_bytes());
    assert!(!reply.headers.contains_key("retry-after"));
    assert_two_accounts(&harness);
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
    assert_traffic(&harness.state, "claude", 2, 1, 0);
}

#[tokio::test]
async fn diagnostic_fallback_to_another_exact_model_invalidates_old_evidence() {
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        2,
        fixed_429(PROVIDER_DIAGNOSTIC),
        |config, _| {
            // Same cooldown family, different exact model. After the first
            // 429 the configured fallback rewrites the identity, but that
            // family's bench prevents a new provider attempt. Family-only
            // diagnostic matching would incorrectly return the old message.
            config.server.fallback_model = Some("claude-sonnet-4-5".into());
        },
    )
    .await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, None);
    assert_eq!(harness.captures.len(), 1);
    assert_eq!(harness.captures.get(0).body["model"], MODEL);
    assert_traffic(&harness.state, "claude", 1, 1, 1);
}

#[tokio::test]
async fn diagnostic_speed_self_heal_cannot_reuse_an_earlier_fast_429() {
    let responder: Responder = Arc::new(|_, index| {
        if index == 0 {
            provider_429(PROVIDER_DIAGNOSTIC)
        } else {
            Response::builder()
                .status(400)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"type":"error","error":{"type":"invalid_request_error","message":"speed is not supported"}}"#))
                .unwrap()
        }
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        2,
        responder,
        |_, _| {},
    )
    .await;
    let reply = harness
        .post_body(json!({
            "model": "claude-opus-5-5",
            "speed": "fast",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "synthetic speed fixture"}]
        }))
        .await;
    // The second response triggers the existing fast-mode self-heal. There
    // is no third upstream attempt: its budget is spent, so the local tail
    // must neither replay the first fast diagnostic nor return the healed 400.
    reply.assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_two_accounts(&harness);
    assert_eq!(harness.captures.get(0).body["speed"], "fast");
    assert_eq!(harness.captures.get(1).body["speed"], "fast");
    assert_traffic(&harness.state, "claude", 2, 1, 1);
}

#[tokio::test]
async fn diagnostic_kimi_compatible_wire_is_not_anthropic_diagnostic_authority() {
    let mut kimi = api_account(ACCOUNT_A, ACCESS_A);
    kimi.provider = Provider::Kimi;
    kimi.credential = Some(Credential::KimiApiKey {
        key: ACCESS_A.into(),
        device_id: "diagnostic-kimi-device".into(),
    });
    kimi.model = Some("kimi-for-coding".into());
    let harness = Harness::start(vec![kimi], 1, fixed_429(PROVIDER_DIAGNOSTIC), |_, _| {}).await;
    harness
        .post()
        .await
        .assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_eq!(harness.captures.get(0).body["model"], "kimi-for-coding");
    assert_traffic(&harness.state, "kimi", 1, 1, 1);
}

#[tokio::test]
async fn diagnostic_idle_429_body_cannot_hold_the_local_refusal_open() {
    let responder: Responder = Arc::new(|_, _| {
        provider_429(Body::from_stream(futures_util::stream::pending::<
            Result<Bytes, std::io::Error>,
        >()))
    });
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        1,
        responder,
        |_, _| {},
    )
    .await;
    // An outer hang guard, not a latency measurement or a claim that this
    // alone proves the exact 250-ms/remaining-parking minimum. The forwarder's
    // ordinary body-idle timeout is deliberately much longer than this guard.
    let reply = tokio::time::timeout(Duration::from_secs(2), harness.post())
        .await
        .expect("diagnostic capture must abandon a permanently idle body");
    reply.assert_local_429(GENERIC_LOCAL_BODY, Some(5));
    assert_eq!(harness.captures.len(), 1);
    assert_model_cooled(&harness.state, ACCOUNT_A, "sonnet");
    assert_traffic(&harness.state, "claude", 1, 1, 1);
}
