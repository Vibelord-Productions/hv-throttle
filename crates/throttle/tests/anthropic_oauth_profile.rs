//! Anthropic OAuth reference-profile contracts at the production HTTP boundary.
//!
//! All credentials, install roots, provider replies and sockets belong to these
//! tests. No harness CLI, operator HOME, provider probe or background lifecycle
//! actor is involved. Register this process/socket target with sqlite + heavy.
//! Expected client names and reference vectors are literals, not codec calls.
//! The token-aware combined constructor uses the ordinary provider serve path.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::{Client, RequestBuilder};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, AnthropicOauthProfileMode, ApiOverflowConfig, Config, PoolsConfig,
    ProviderPoolProfileConfig, RoutingStrategy, ServerConfig,
};
use throttle::credential::Credential;
use throttle::inference_outcome::FailureKind;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::proxy::{create_app_with_state_and_tokens, LiveCredentials};
use throttle::quota::{SseSemanticTerminal, UsageCompleteness};
use throttle::state::{RequestLog, StateStore};
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

const MODEL: &str = "claude-sonnet-4-6";
const ACCOUNT_A: &str = "profile-oauth-a";
const ACCOUNT_B: &str = "profile-oauth-b";
const PAID_ACCOUNT: &str = "profile-paid-companion";
const ACCESS_A: &str = "synthetic-profile-access-a";
const ACCESS_B: &str = "synthetic-profile-access-b";
const PAID_KEY: &str = "sk-ant-oat01-synthetic-but-typed-api-key";
const CALLER_UA: &str = "synthetic-raw-http-client/1";
const PROFILE_UA: &str = "claude-cli/2.1.332 (external, cli)";
const SDK_IDENTITY: &str = "You are a Claude agent, built on Anthropic's Claude Agent SDK.";
const NATIVE_IDENTITY: &str = "You are Claude Code, Anthropic's official CLI for Claude.";
const BILLING_HELLO: &str =
    "x-anthropic-billing-header: cc_version=2.1.332.9a2; cc_entrypoint=sdk-cli; cch=185f8;";
const SHORT_TOOL: &str = "lookup";
const SHORT_ALIAS: &str = "mcp_TbG9va3Vw";
// 23 characters, 46 UTF-8 bytes: the hash arm, not the <=44-byte arm.
const LONG_TOOL: &str = concat!("éééééééééé", "éééééééééé", "ééé");
const LONG_ALIAS: &str = "mcp_H5w_jeVFtRSEsglHT59xLFKH0p-CTBlid-r6HWEu1hro";
const FORGED_ALIAS: &str = "mcp_TZm9yZ2Vk";
const SUCCESS: &str = r#"{"id":"msg_profile","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":100,"cache_read_input_tokens":200,"cache_creation_input_tokens":400,"output_tokens":7}}"#;
// Only __TOOL__ is a response tool name. Every __DATA__ is deliberately DATA,
// including a tool-shaped nested object that has no protocol name authority.
const TOOL_RESPONSE: &str = r#"{ "id":"__DATA__", "type":"message", "role":"assistant", "model":"claude-sonnet-4-6", "content":[{"type":"tool_use","id":"stable-call-id","name":"__TOOL__","input":{"name":"__DATA__","huge":9007199254740993,"sci":1e+09,"nested":{"type":"tool_use","name":"__DATA__"}}},{"type":"text","text":"__DATA__"}], "stop_reason":"tool_use", "stop_sequence":null, "usage":{"input_tokens":100,"cache_read_input_tokens":200,"cache_creation_input_tokens":400,"output_tokens":7} }"#;

struct TestServer {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { addr, task }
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
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

impl CapturedRequest {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    }

    fn assert_auth(&self, upstream_token: &str, local_token: &str) {
        assert_eq!(
            self.header("authorization"),
            format!("Bearer {upstream_token}")
        );
        assert!(!self.headers.contains_key("x-api-key"));
        for value in self.headers.values() {
            assert!(
                !value
                    .as_bytes()
                    .windows(local_token.len())
                    .any(|part| part == local_token.as_bytes()),
                "the temporary local client credential must never reach the provider"
            );
        }
    }

    fn assert_profile(&self) {
        assert_eq!(self.header("user-agent"), PROFILE_UA);
        let betas: Vec<_> = self
            .header("anthropic-beta")
            .split(',')
            .map(str::trim)
            .collect();
        for expected in ["oauth-2025-04-20", "interleaved-thinking-2025-05-14"] {
            assert_eq!(betas.iter().filter(|beta| **beta == expected).count(), 1);
        }
        let body = self.json();
        let system = body["system"].as_array().unwrap();
        assert_eq!(
            system
                .iter()
                .filter(|block| block["text"] == SDK_IDENTITY)
                .count(),
            1
        );
        assert_eq!(
            system
                .iter()
                .filter(|block| block["text"]
                    .as_str()
                    .is_some_and(|text| text.starts_with("x-anthropic-billing-header:")))
                .count(),
            1
        );
    }

    fn assert_unprofiled(&self) {
        self.assert_unprofiled_with_user_agent(CALLER_UA);
    }

    fn assert_unprofiled_with_user_agent(&self, expected: &str) {
        assert_eq!(self.header("user-agent"), expected);
        assert!(!self
            .header("anthropic-beta")
            .contains("interleaved-thinking-2025-05-14"));
        let raw = std::str::from_utf8(&self.body).unwrap();
        assert!(!raw.contains(SDK_IDENTITY));
        assert!(!raw.contains("x-anthropic-billing-header:"));
    }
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

fn upstream_app(captures: Captures, responder: Responder) -> Router {
    Router::new().fallback(move |request: Request| {
        let captures = captures.clone();
        let responder = responder.clone();
        async move {
            let (parts, body) = request.into_parts();
            let request = CapturedRequest {
                uri: parts.uri.to_string(),
                headers: parts.headers,
                body: axum::body::to_bytes(body, 1024 * 1024).await.unwrap(),
            };
            let index = {
                let mut entries = captures.0.lock().unwrap();
                let index = entries.len();
                entries.push(request.clone());
                index
            };
            responder(&request, index)
        }
    })
}

fn oauth_account(name: &str, access: &str) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        provider: Provider::Anthropic,
        plan_type: "max".into(),
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: access.into(),
            refresh_token: "synthetic-profile-refresh-never-used".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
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

fn api_account() -> AccountConfig {
    let mut account = oauth_account(PAID_ACCOUNT, PAID_KEY);
    account.provider = Provider::AnthropicApi;
    account.plan_type = "api-overflow".into();
    account.credential = Some(Credential::Apikey {
        key: PAID_KEY.into(),
    });
    account
}

fn base_config(upstream: String, accounts: Vec<AccountConfig>) -> Config {
    let mut pools = PoolsConfig::default();
    pools.claude.traffic_control.queue_wait_ms = 200;
    pools.claude.traffic_control.max_upstream_attempts = 2;
    pools.kimi.traffic_control.queue_wait_ms = 200;
    pools.kimi.traffic_control.max_upstream_attempts = 2;
    Config {
        server: ServerConfig {
            upstream_url: upstream,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Carousel,
            request_timeout_secs: 2,
            max_startup_wait_ms: 0,
            telemetry: false,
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

fn reference(config: &mut Config) {
    config.pools.profiles.pools.insert(
        "claude".into(),
        ProviderPoolProfileConfig {
            anthropic_oauth: AnthropicOauthProfileMode::Reference,
        },
    );
}

struct Harness {
    proxy: TestServer,
    _upstream: TestServer,
    client: Client,
    state: StateStore,
    captures: Captures,
    live_credentials: LiveCredentials,
    local_token: String,
    // Retain the synthetic installation until every HTTP owner has been dropped.
    _install: TempDir,
}

impl Harness {
    async fn start(
        accounts: Vec<AccountConfig>,
        responder: Responder,
        configure: impl FnOnce(&mut Config, &StateStore),
    ) -> Self {
        let install = tempfile::tempdir().unwrap();
        let paths = RuntimePaths::from_roots(
            &PRODUCTION_IDENTITY,
            install.path().join("config"),
            install.path().join("data"),
        );
        let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap();
        let local_token = tokens.for_pool("claude").unwrap().to_owned();
        let captures = Captures::default();
        let upstream = TestServer::start(upstream_app(captures.clone(), responder)).await;
        let mut config = base_config(upstream.url(), accounts);
        let state = StateStore::new_empty();
        configure(&mut config, &state);
        let (app, live_credentials, telemetry) =
            create_app_with_state_and_tokens(config, state.clone(), None, &tokens).unwrap();
        assert!(telemetry.is_none());
        Self {
            proxy: TestServer::start(app).await,
            _upstream: upstream,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            state,
            captures,
            live_credentials,
            local_token,
            _install: install,
        }
    }

    async fn reference(responder: Responder) -> Self {
        Self::start(
            vec![oauth_account(ACCOUNT_A, ACCESS_A)],
            responder,
            |config, _| reference(config),
        )
        .await
    }

    fn request(&self, path: &str, body: impl Into<Bytes>) -> RequestBuilder {
        self.client
            .post(format!("{}{path}", self.proxy.url()))
            .header("x-api-key", &self.local_token)
            .header("content-type", "application/json")
            .header("user-agent", CALLER_UA)
            .body(body.into())
    }

    async fn post(&self, body: Value) -> reqwest::Response {
        self.request("/v1/messages", serde_json::to_vec(&body).unwrap())
            .send()
            .await
            .unwrap()
    }

    async fn log(&self, account: &str) -> RequestLog {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(log) = self
                    .state
                    .recent_requests_snapshot()
                    .into_iter()
                    .find(|log| log.account == account && log.outcome.is_some())
                {
                    return log;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the production body owner must record its terminal")
    }

    fn assert_attempts(&self, pool: &str, attempts: u64, rejections: u64, paid: u64) {
        let buckets = self.state.throughput_window(pool, 3600);
        assert_eq!(
            buckets.iter().map(|bucket| bucket.attempts).sum::<u64>(),
            attempts
        );
        assert_eq!(
            buckets.iter().map(|bucket| bucket.n429).sum::<u64>(),
            rejections
        );
        assert_eq!(
            buckets.iter().map(|bucket| bucket.paid_reqs).sum::<u64>(),
            paid
        );
    }

    fn assert_no_paid_effect(&self) {
        assert_eq!(self.state.savings_snapshot().today_paid_usd, 0.0);
        for account in [ACCOUNT_A, ACCOUNT_B, PAID_ACCOUNT] {
            assert_eq!(self.state.reserved_today_usd(account), 0.0);
        }
        let buckets = self.state.throughput_window("claude", 3600);
        assert_eq!(
            buckets.iter().map(|bucket| bucket.paid_usd).sum::<f64>(),
            0.0
        );
    }
}

fn messages() -> Value {
    json!({"model": MODEL, "max_tokens": 8, "messages": [{"role": "user", "content": "Hello"}]})
}

fn tool_request(name: &str) -> Value {
    json!({
        "model": MODEL,
        "max_tokens": 8,
        "tools": [{"name": name, "description": "fixture", "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}}}],
        "tool_choice": {"type": "tool", "name": name},
        "messages": [
            {"role": "user", "content": "Hello"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "stable-call-id", "name": name, "input": {"name": name}},
                {"type": "tool_use", "id": "history-call-id", "name": "retired_lookup", "input": {"name": "retired-data"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "stable-call-id", "content": [{"type": "text", "text": "unchanged result"}], "name": name},
                {"type": "tool_result", "tool_use_id": "history-call-id", "content": "old result"}
            ]}
        ]
    })
}

fn success(body: impl Into<Body>, content_type: &str) -> Response {
    Response::builder()
        .status(200)
        .header("content-type", content_type)
        .header("anthropic-ratelimit-unified-5h-status", "allowed")
        .header("anthropic-ratelimit-unified-5h-utilization", "0.10")
        .header("anthropic-ratelimit-unified-7d-status", "allowed")
        .header("anthropic-ratelimit-unified-7d-utilization", "0.20")
        .body(body.into())
        .unwrap()
}

fn success_responder() -> Responder {
    Arc::new(|_, _| success(SUCCESS, "application/json"))
}

fn response_tool_name(request: &CapturedRequest) -> String {
    request.json()["tools"][0]["name"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn tool_response(tool_name: &str, data: &str) -> String {
    TOOL_RESPONSE
        .replace("__TOOL__", tool_name)
        .replace("__DATA__", data)
}

fn echo_tool() -> Responder {
    Arc::new(|request, _| {
        let alias = response_tool_name(request);
        success(tool_response(&alias, &alias), "application/json")
    })
}

fn burst_429() -> Response {
    Response::builder()
        .status(429)
        .header("content-type", "application/json")
        .header("retry-after", "600")
        .header("anthropic-ratelimit-unified-5h-status", "allowed")
        .header("anthropic-ratelimit-unified-5h-utilization", "0.10")
        .header("anthropic-ratelimit-unified-7d-status", "allowed")
        .header("anthropic-ratelimit-unified-7d-utilization", "0.20")
        .body(Body::from(
            r#"{"type":"error","error":{"type":"rate_limit_error","message":"synthetic refusal"}}"#,
        ))
        .unwrap()
}

fn sse_start() -> &'static str {
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_profile_sse\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":200,\"cache_creation_input_tokens\":400,\"output_tokens\":0}}}\n\n"
}

fn tool_sse(tool_name: &str, data: &str) -> String {
    let mut output = sse_start().to_owned();
    let start = json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"stable-call-id","name":tool_name,"input":{}}});
    output.push_str(&format!("event: content_block_start\ndata: {start}\n\n"));
    let delta = json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":format!("{{\"name\":\"{data}\",\"text\":\"héllo\",\"huge\":9007199254740993,\"sci\":1e+09}}")}});
    output.push_str(&format!("event: content_block_delta\ndata: {delta}\n\n"));
    output.push_str(
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    output.push_str("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":7}}\n\n");
    output.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
    output
}

fn fragmented_body(text: String) -> Body {
    // Individual upstream chunks split JSON tokens, frames and UTF-8 scalars.
    let bytes = Bytes::from(text);
    let chunks: Vec<_> = (0..bytes.len())
        .step_by(3)
        .map(|start| Ok::<_, std::io::Error>(bytes.slice(start..(start + 3).min(bytes.len()))))
        .collect();
    Body::from_stream(futures_util::stream::iter(chunks))
}

fn sse_events(text: &str) -> Vec<Value> {
    text.split("\n\n")
        .filter(|frame| !frame.is_empty())
        .map(|frame| {
            let mut lines = frame.lines();
            let event = lines.next().unwrap().strip_prefix("event: ").unwrap();
            let data: Value =
                serde_json::from_str(lines.next().unwrap().strip_prefix("data: ").unwrap())
                    .unwrap();
            assert_eq!(data["type"], event);
            assert!(
                lines.next().is_none(),
                "no synthetic or untyped frame payload"
            );
            data
        })
        .collect()
}

async fn assert_rejected_response(mut response: reqwest::Response) -> Vec<u8> {
    let status = response.status().as_u16();
    if matches!(status, 500 | 502) {
        let body: Value = response.json().await.unwrap();
        assert!(body["error"].is_object());
        return Vec::new();
    }
    assert_eq!(
        status, 200,
        "only a typed server error or failed response body is legitimate"
    );
    let mut partial = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => partial.extend_from_slice(&chunk),
            Ok(None) => panic!("an invalid owned tool name must not become clean HTTP 200 EOF"),
            Err(error) => {
                assert!(!error.is_timeout(), "a timeout is not a codec rejection");
                assert!(
                    error.is_body() || error.is_decode(),
                    "unexpected body failure: {error}"
                );
                return partial;
            }
        }
    }
}

#[tokio::test]
async fn reference_raw_messages_profiles_only_the_selected_oauth_http_attempt() {
    let harness = Harness::reference(success_responder()).await;
    let body = serde_json::to_vec(&messages()).unwrap();
    let response = harness
        .request("/v1/messages?beta=true", body.clone())
        .header("anthropic-version", "2023-06-01")
        .header(
            "anthropic-beta",
            "caller-feature-2099-01-01,oauth-2025-04-20",
        )
        .header("content-length", body.len().to_string())
        .header("content-digest", "sha-256=:synthetic-stale-digest:")
        .header("digest", "synthetic-stale-digest")
        .header("x-throttle-owner", "must-not-cross-the-provider-boundary")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), SUCCESS.as_bytes());
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    request.assert_auth(ACCESS_A, &harness.local_token);
    request.assert_profile();
    assert_eq!(request.uri, "/v1/messages?beta=true");
    assert_eq!(request.json()["system"][0]["text"], BILLING_HELLO);
    assert_eq!(request.json()["model"], MODEL);
    assert_eq!(request.json()["max_tokens"], 8);
    assert_eq!(request.json()["messages"], messages()["messages"]);
    assert!(request
        .header("anthropic-beta")
        .contains("caller-feature-2099-01-01"));
    assert_eq!(request.header("anthropic-version"), "2023-06-01");
    assert_eq!(
        request.header("anthropic-dangerous-direct-browser-access"),
        "true"
    );
    assert!(!request.headers.contains_key("x-throttle-owner"));
    assert!(!request.headers.contains_key("content-digest"));
    assert!(!request.headers.contains_key("digest"));
    if let Some(length) = request.headers.get("content-length") {
        assert_eq!(
            length.to_str().unwrap().parse::<usize>().unwrap(),
            request.body.len()
        );
        assert_ne!(request.body.len(), body.len());
    }
    let log = harness.log(ACCOUNT_A).await;
    assert_eq!(log.model, MODEL);
    assert_eq!(
        (
            log.input_tokens,
            log.cache_read_tokens,
            log.cache_creation_tokens,
            log.output_tokens
        ),
        (100, 200, 400, 7)
    );
    assert!(!log.paid);
    assert_eq!(log.outcome.unwrap().failure, None);
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn omitted_and_explicit_none_preserve_raw_body_and_the_existing_query_policy() {
    for explicit_none in [false, true] {
        let harness = Harness::start(
            vec![oauth_account(ACCOUNT_A, ACCESS_A)],
            echo_tool(),
            |config, _| {
                if explicit_none {
                    config.pools.profiles.pools.insert(
                        "claude".into(),
                        ProviderPoolProfileConfig {
                            anthropic_oauth: AnthropicOauthProfileMode::None,
                        },
                    );
                }
            },
        )
        .await;
        let raw = serde_json::to_vec_pretty(&tool_request(SHORT_TOOL)).unwrap();
        let response = harness
            .request("/v1/messages?beta=true", raw.clone())
            .header("anthropic-beta", "caller-feature-2099-01-01")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            tool_response("lookup", "lookup").as_bytes()
        );
        assert_eq!(harness.captures.len(), 1);
        let request = harness.captures.get(0);
        request.assert_unprofiled();
        request.assert_auth(ACCESS_A, &harness.local_token);
        assert_eq!(request.body.as_ref(), raw.as_slice());
        // WP-2 step 4 (BEY-7180): the unprofiled native passthrough now keeps
        // the client's exact `?beta=true` (and only that query), matching the
        // profiled form above.
        assert_eq!(
            request.uri, "/v1/messages?beta=true",
            "None forwards the native beta query unchanged"
        );
        assert!(request
            .header("anthropic-beta")
            .contains("caller-feature-2099-01-01"));
        harness.assert_attempts("claude", 1, 0, 0);
        harness.assert_no_paid_effect();
    }
}

#[tokio::test]
async fn owned_json_tools_round_trip_short_and_long_unicode_names_without_touching_data_lexemes() {
    for (original, expected_alias) in [(SHORT_TOOL, SHORT_ALIAS), (LONG_TOOL, LONG_ALIAS)] {
        let harness = Harness::reference(Arc::new(|request, _| {
            let alias = response_tool_name(request);
            let raw = tool_response(&alias, &alias);
            let mut response = success(raw.clone(), "application/json");
            response
                .headers_mut()
                .insert("content-length", raw.len().to_string().parse().unwrap());
            response.headers_mut().insert(
                "content-digest",
                "synthetic-source-representation".parse().unwrap(),
            );
            response
                .headers_mut()
                .insert("etag", "synthetic-source-representation".parse().unwrap());
            response
        }))
        .await;
        let mut raw = serde_json::to_string_pretty(&tool_request(original)).unwrap();
        raw = raw.replacen(
            "\"max_tokens\": 8",
            "\"max_tokens\": 8, \"untouched_numbers\": {\"huge\":9007199254740993,\"sci\":1e+09}",
            1,
        );
        assert!(raw.contains("\"sci\":1e+09"));
        let response = harness.request("/v1/messages", raw).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(!response.headers().contains_key("content-digest"));
        assert!(!response.headers().contains_key("etag"));
        let response_length = response
            .headers()
            .get("content-length")
            .map(|value| value.to_str().unwrap().parse::<usize>().unwrap());
        let output = response.bytes().await.unwrap();
        if let Some(length) = response_length {
            assert_eq!(length, output.len());
        }
        assert_eq!(harness.captures.len(), 1);
        let request = harness.captures.get(0);
        request.assert_profile();
        let body = request.json();
        assert_eq!(body["tools"][0]["name"], expected_alias);
        assert_eq!(body["tool_choice"]["name"], expected_alias);
        assert_eq!(body["messages"][1]["content"][0]["name"], expected_alias);
        assert_eq!(body["messages"][1]["content"][0]["id"], "stable-call-id");
        assert_eq!(body["messages"][1]["content"][0]["input"]["name"], original);
        assert_eq!(
            body["messages"][2]["content"][0]["tool_use_id"],
            "stable-call-id"
        );
        assert_eq!(body["messages"][2]["content"][0]["name"], original);
        assert_ne!(body["messages"][1]["content"][1]["name"], "retired_lookup");
        let upstream_raw = std::str::from_utf8(&request.body).unwrap();
        assert!(upstream_raw.contains("\"huge\":9007199254740993"));
        assert!(upstream_raw.contains("\"sci\":1e+09"));
        let expected = tool_response(original, expected_alias);
        assert_eq!(
            output.as_ref(),
            expected.as_bytes(),
            "only the protocol-owned tool_use.name string may change"
        );
        let output: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(output["content"][0]["name"], original);
        assert_eq!(output["content"][0]["input"]["name"], expected_alias);
        assert_eq!(
            output["content"][0]["input"]["nested"]["name"],
            expected_alias
        );
        harness.assert_attempts("claude", 1, 0, 0);
    }
}

#[tokio::test]
async fn owned_sse_reassembles_fragmented_utf8_and_preserves_native_events_usage_and_tool_input() {
    let responder: Responder = Arc::new(|request, _| {
        let alias = response_tool_name(request);
        success(
            fragmented_body(tool_sse(&alias, &alias)),
            "text/event-stream",
        )
    });
    let harness = Harness::reference(responder).await;
    let mut body = tool_request(LONG_TOOL);
    body["stream"] = json!(true);
    let mut response = harness.post(body).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut output = String::new();
    while let Some(chunk) = response.chunk().await.unwrap() {
        output.push_str(
            std::str::from_utf8(&chunk)
                .expect("each profile-emitted HTTP body chunk is valid UTF-8"),
        );
    }
    assert_eq!(output, tool_sse(LONG_TOOL, LONG_ALIAS));
    let events = sse_events(&output);
    assert_eq!(events.len(), 6);
    assert_eq!(events[1]["content_block"]["name"], LONG_TOOL);
    assert_eq!(events[2]["delta"]["partial_json"], format!("{{\"name\":\"{LONG_ALIAS}\",\"text\":\"héllo\",\"huge\":9007199254740993,\"sci\":1e+09}}"));
    assert_eq!(events[4]["usage"]["output_tokens"], 7);
    assert_eq!(events[5], json!({"type":"message_stop"}));
    assert!(!output.contains("[DONE]"));
    let log = harness.log(ACCOUNT_A).await;
    assert_eq!(
        (
            log.input_tokens,
            log.cache_read_tokens,
            log.cache_creation_tokens,
            log.output_tokens
        ),
        (100, 200, 400, 7)
    );
    let outcome = log.outcome.unwrap();
    assert_eq!(outcome.semantic_terminal, SseSemanticTerminal::Completed);
    assert_eq!(outcome.usage_completeness, UsageCompleteness::Definitive);
    assert!(outcome.clean_eof);
    assert_eq!(outcome.failure, None);
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn native_cli_and_preformatted_sdk_bypass_body_restrictions_and_never_acquire_a_reverse_map()
{
    for system in [
        json!([{"type":"text","text":BILLING_HELLO},{"type":"text","text":SDK_IDENTITY}]),
        json!(format!("{NATIVE_IDENTITY}\nNative caller instructions.")),
    ] {
        let harness = Harness::reference(Arc::new(|_, _| {
            success(tool_response(LONG_ALIAS, LONG_ALIAS), "application/json")
        }))
        .await;
        let mut body = messages();
        body["system"] = system;
        // Server tools and incoming aliases are native-client-owned, not ours.
        body["tools"] = json!([{"type":"web_search_20250305","name":"web_search"},{"name":LONG_ALIAS,"input_schema":{"type":"object"}}]);
        let raw = serde_json::to_vec_pretty(&body).unwrap();
        let response = harness
            .request("/v1/messages?beta=true", raw.clone())
            .header("x-throttle-owner", "local-owner-only")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            tool_response(LONG_ALIAS, LONG_ALIAS).as_bytes()
        );
        assert_eq!(harness.captures.len(), 1);
        let request = harness.captures.get(0);
        assert_eq!(request.body.as_ref(), raw.as_slice());
        assert_eq!(request.uri, "/v1/messages?beta=true");
        assert_eq!(request.header("user-agent"), CALLER_UA);
        assert!(!request
            .header("anthropic-beta")
            .contains("interleaved-thinking"));
        assert!(!request.headers.contains_key("x-throttle-owner"));
        request.assert_auth(ACCESS_A, &harness.local_token);
        harness.assert_attempts("claude", 1, 0, 0);
    }
}

#[tokio::test]
async fn typed_api_key_with_oauth_looking_bytes_does_not_select_the_profile_or_oauth_headers() {
    let harness = Harness::start(vec![api_account()], echo_tool(), |config, _| {
        reference(config)
    })
    .await;
    let raw = serde_json::to_vec_pretty(&tool_request(SHORT_TOOL)).unwrap();
    let response = harness
        .request("/v1/messages", raw.clone())
        .header(
            "anthropic-beta",
            "oauth-2025-04-20,caller-feature-2099-01-01",
        )
        .header("anthropic-dangerous-direct-browser-access", "true")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["content"][0]["name"],
        "lookup"
    );
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    request.assert_unprofiled();
    request.assert_auth(PAID_KEY, &harness.local_token);
    assert_eq!(request.body.as_ref(), raw.as_slice());
    assert_eq!(
        request.header("anthropic-beta"),
        "caller-feature-2099-01-01"
    );
    assert!(!request
        .headers
        .contains_key("anthropic-dangerous-direct-browser-access"));
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn selected_kimi_compatible_wire_inside_a_claude_pool_is_not_anthropic_profile_authority() {
    let mut kimi = oauth_account("profile-kimi", ACCESS_B);
    kimi.provider = Provider::Kimi;
    kimi.credential = Some(Credential::KimiApiKey {
        key: ACCESS_B.into(),
        device_id: "synthetic-profile-kimi-device".into(),
    });
    kimi.model = Some("kimi-for-coding".into());
    let harness = Harness::start(
        vec![kimi, oauth_account(ACCOUNT_A, ACCESS_A)],
        echo_tool(),
        |config, state| {
            reference(config);
            state.set_cooldown(ACCOUNT_A, 60_000);
        },
    )
    .await;
    let response = harness.post(tool_request(SHORT_TOOL)).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["content"][0]["name"],
        "lookup"
    );
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    // Kimi's existing device dialect owns its UA even without this feature.
    // Profile exclusion must preserve that exact contract, not a generic UA.
    request.assert_unprofiled_with_user_agent(&format!("throttle/{}", env!("CARGO_PKG_VERSION")));
    request.assert_auth(ACCESS_B, &harness.local_token);
    assert_eq!(
        request.header("x-msh-device-id"),
        "synthetic-profile-kimi-device"
    );
    assert!(!request.headers.contains_key("anthropic-beta"));
    assert_eq!(request.json()["tools"][0]["name"], "lookup");
    assert_eq!(request.json()["model"], "kimi-for-coding");
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn local_no_auth_openai_wire_never_receives_an_anthropic_profile_or_client_credential() {
    const LOCAL_RESPONSE: &str = r#"{"id":"local-fixture","object":"chat.completion","model":"local-model","choices":[{"index":0,"message":{"role":"assistant","content":"local hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;
    let mut local = oauth_account("profile-local", ACCESS_A);
    local.provider = Provider::Local;
    local.credential = None;
    let harness = Harness::start(
        vec![local],
        Arc::new(|_, _| success(LOCAL_RESPONSE, "application/json")),
        |config, _| reference(config),
    )
    .await;
    let raw = serde_json::to_vec_pretty(&json!({"model":"local-model","max_tokens":8,"messages":[{"role":"user","content":"Hello"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]})).unwrap();
    let response = harness
        .request("/v1/chat/completions", raw.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        LOCAL_RESPONSE.as_bytes()
    );
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    assert_eq!(request.uri, "/v1/chat/completions");
    assert_eq!(request.body.as_ref(), raw.as_slice());
    assert!(request.header("authorization").is_empty());
    assert!(request.header("x-api-key").is_empty());
    request.assert_unprofiled();
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn live_oauth_to_api_key_transition_skips_profile_despite_the_startup_provider_label() {
    let harness = Harness::reference(echo_tool()).await;
    harness.live_credentials.write().await.insert(
        ACCOUNT_A.into(),
        Credential::Apikey {
            key: PAID_KEY.into(),
        }
        .into(),
    );
    let raw = serde_json::to_vec_pretty(&tool_request(SHORT_TOOL)).unwrap();
    let response = harness
        .request("/v1/messages", raw.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["content"][0]["name"],
        "lookup"
    );
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    request.assert_unprofiled();
    request.assert_auth(PAID_KEY, &harness.local_token);
    assert_eq!(request.body.as_ref(), raw.as_slice());
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn live_oauth_successor_is_the_exact_credential_that_selects_and_authenticates_the_profile() {
    let harness = Harness::reference(echo_tool()).await;
    let successor = oauth_account(ACCOUNT_A, ACCESS_B).credential.unwrap();
    harness
        .live_credentials
        .write()
        .await
        .insert(ACCOUNT_A.into(), successor.into());
    let response = harness.post(tool_request(SHORT_TOOL)).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["content"][0]["name"],
        "lookup"
    );
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    request.assert_profile();
    request.assert_auth(ACCESS_B, &harness.local_token);
    assert_eq!(request.json()["tools"][0]["name"], SHORT_ALIAS);
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn oauth_429_failover_profiles_each_attempt_once_from_the_canonical_request() {
    let responder: Responder = Arc::new(|request, index| {
        if index == 0 {
            return burst_429();
        }
        let alias = response_tool_name(request);
        success(tool_response(&alias, &alias), "application/json")
    });
    let harness = Harness::start(
        vec![
            oauth_account(ACCOUNT_A, ACCESS_A),
            oauth_account(ACCOUNT_B, ACCESS_B),
        ],
        responder,
        |config, _| reference(config),
    )
    .await;
    let response = harness.post(tool_request(LONG_TOOL)).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["content"][0]["name"],
        LONG_TOOL
    );
    assert_eq!(harness.captures.len(), 2);
    for (index, access) in [ACCESS_A, ACCESS_B].into_iter().enumerate() {
        let request = harness.captures.get(index);
        request.assert_auth(access, &harness.local_token);
        request.assert_profile();
        assert_eq!(request.json()["tools"][0]["name"], LONG_ALIAS);
        assert_eq!(request.json()["tool_choice"]["name"], LONG_ALIAS);
        assert_eq!(
            request.json()["messages"][1]["content"][0]["name"],
            LONG_ALIAS
        );
    }
    assert_eq!(harness.captures.get(0).body, harness.captures.get(1).body);
    assert_eq!(
        harness.state.rate_limit_snapshot()[ACCOUNT_A].utilization_7d,
        Some(0.20)
    );
    assert!(!harness.state.is_exhausted(ACCOUNT_A));
    let log = harness.log(ACCOUNT_B).await;
    assert_eq!(log.outcome.unwrap().failure, None);
    harness.assert_attempts("claude", 2, 1, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn paid_overflow_restarts_unprofiled_and_settles_its_own_complete_four_class_usage() {
    let observed_hold = Arc::new(Mutex::new(None));
    let state_for_upstream = Arc::new(Mutex::new(None::<StateStore>));
    let state_for_setup = state_for_upstream.clone();
    let hold_for_upstream = observed_hold.clone();
    let responder: Responder = Arc::new(move |request, index| {
        if index == 0 {
            return burst_429();
        }
        let state = state_for_upstream.lock().unwrap().clone().unwrap();
        *hold_for_upstream.lock().unwrap() = Some(state.reserved_today_usd(PAID_ACCOUNT));
        let name = response_tool_name(request);
        success(tool_response(&name, &name), "application/json")
    });
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A), api_account()],
        responder,
        move |config, state| {
            reference(config);
            config.api_overflow = ApiOverflowConfig {
                enabled: true,
                account: Some(PAID_ACCOUNT.into()),
                daily_budget_usd: 100.0,
                budget_explicit: true,
                warmup_requests: 0,
                warmup_ms: 0,
                ..ApiOverflowConfig::default()
            };
            let existing = state
                .reserve_budget("profile-unrelated-paid", 0.5, 10.0)
                .unwrap();
            assert_eq!(
                state
                    .complete_budget_reservation(&existing, None)
                    .unwrap()
                    .cost_usd,
                0.5
            );
            state
                .reserve_budget("profile-unrelated-paid", 0.25, 10.0)
                .unwrap();
            *state_for_setup.lock().unwrap() = Some(state.clone());
        },
    )
    .await;
    let original = tool_request(LONG_TOOL);
    let response = harness.post(original.clone()).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["content"][0]["name"],
        LONG_TOOL
    );
    assert_eq!(harness.captures.len(), 2);
    let subscription = harness.captures.get(0);
    subscription.assert_auth(ACCESS_A, &harness.local_token);
    subscription.assert_profile();
    assert_eq!(subscription.json()["tools"][0]["name"], LONG_ALIAS);
    let paid = harness.captures.get(1);
    paid.assert_auth(PAID_KEY, &harness.local_token);
    paid.assert_unprofiled();
    assert_eq!(
        paid.json(),
        original,
        "the paid request must not inherit any subscription body mutation"
    );
    assert!(!paid.header("anthropic-beta").contains("oauth-2025-04-20"));
    assert!(!paid
        .headers
        .contains_key("anthropic-dangerous-direct-browser-access"));
    let hold = observed_hold
        .lock()
        .unwrap()
        .expect("a real reservation must exist before the fake paid socket is served");
    assert!(hold > 0.001965);
    let log = harness.log(PAID_ACCOUNT).await;
    assert!(log.paid);
    assert_eq!(
        (
            log.input_tokens,
            log.cache_read_tokens,
            log.cache_creation_tokens,
            log.output_tokens
        ),
        (100, 200, 400, 7)
    );
    assert_eq!(log.outcome.unwrap().failure, None);
    // Sonnet 4.6: 100*$3 + 200*$0.30 + 400*$3.75 + 7*$15 per MTok.
    assert_eq!(
        (harness.state.account_spend_today_usd(PAID_ACCOUNT) * 1_000_000.0).round() as u64,
        1_965
    );
    assert_eq!(harness.state.reserved_today_usd(PAID_ACCOUNT), 0.0);
    assert_eq!(
        harness
            .state
            .account_spend_today_usd("profile-unrelated-paid"),
        0.5
    );
    assert_eq!(
        harness.state.reserved_today_usd("profile-unrelated-paid"),
        0.25
    );
    assert_eq!(
        (harness.state.savings_snapshot().today_paid_usd * 1_000_000.0).round() as u64,
        501_965
    );
    assert_eq!(
        (harness
            .state
            .throughput_window("claude", 3600)
            .iter()
            .map(|bucket| bucket.paid_usd)
            .sum::<f64>()
            * 1_000_000.0)
            .round() as u64,
        1_965
    );
    harness.assert_attempts("claude", 2, 1, 1);
}

#[tokio::test]
async fn raw_openai_chat_bridge_profiles_the_provider_body_then_restores_before_the_response_bridge(
) {
    let harness = Harness::reference(echo_tool()).await;
    let body = json!({
        "model": MODEL, "max_tokens": 8,
        "messages": [{"role":"user","content":"Hello"}],
        "tools": [{"type":"function","function":{"name":LONG_TOOL,"description":"fixture","parameters":{"type":"object"}}}]
    });
    let response = harness
        .request("/v1/chat/completions", serde_json::to_vec(&body).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let output: Value = response.json().await.unwrap();
    assert_eq!(output["object"], "chat.completion");
    assert_eq!(
        output["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
        LONG_TOOL
    );
    assert_eq!(output["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(harness.captures.len(), 1);
    let request = harness.captures.get(0);
    assert_eq!(request.uri, "/v1/messages");
    request.assert_profile();
    request.assert_auth(ACCESS_A, &harness.local_token);
    assert_eq!(request.json()["tools"][0]["name"], LONG_ALIAS);
    let log = harness.log(ACCOUNT_A).await;
    assert_eq!(
        (
            log.input_tokens,
            log.cache_read_tokens,
            log.cache_creation_tokens,
            log.output_tokens
        ),
        (100, 200, 400, 7)
    );
    assert_eq!(log.outcome.unwrap().failure, None);
    harness.assert_attempts("claude", 1, 0, 0);
    harness.assert_no_paid_effect();
}

#[tokio::test]
async fn malformed_and_unoffered_client_shapes_refuse_before_any_provider_attempt() {
    let mut missing_name = messages();
    missing_name["tools"] = json!([{"input_schema":{"type":"object"}}]);
    let mut unoffered = tool_request(SHORT_TOOL);
    // DEF-2039: history encodes "retired_lookup" but grants it no choice authority.
    unoffered["tool_choice"] = json!({"type":"tool","name":"retired_lookup"});
    let mut duplicate = tool_request(SHORT_TOOL);
    duplicate["tools"] =
        json!([{"name":"lookup","input_schema":{}},{"name":"lookup","input_schema":{}}]);
    let mut inputs: Vec<_> = [missing_name, unoffered, duplicate]
        .iter()
        .map(|value| serde_json::to_vec(value).unwrap())
        .collect();
    inputs.push(br#"{"model":"claude-sonnet-4-6","max_tokens":8,"messages":[]"#.to_vec());
    for input in inputs {
        let harness = Harness::reference(success_responder()).await;
        let response = harness.request("/v1/messages", input).send().await.unwrap();
        assert_eq!(response.status(), 400);
        let error: Value = response.json().await.unwrap();
        assert!(error["error"].is_object());
        assert_eq!(harness.captures.len(), 0);
        harness.assert_attempts("claude", 0, 0, 0);
        harness.assert_no_paid_effect();
    }
}

#[tokio::test]
async fn unowned_server_tool_and_mcp_server_shapes_bypass_on_the_unprofiled_wire() {
    // DEF-2088 / DEF-2076 (bwllaming/bw-tools#489): a body the formatter does
    // not own is a typed bypass, never a 400, so one WebSearch or MCP turn
    // cannot refuse every later turn. The attempt leaves byte for byte on the
    // canonical unprofiled wire with no AppliedProfile and no response decoder.
    let mut unsupported = messages();
    unsupported["tools"] = json!([{"type":"web_search_20250305","name":"web_search"}]);
    let mut server = messages();
    server["mcp_servers"] = json!([]);
    for value in [unsupported, server] {
        let raw = serde_json::to_vec_pretty(&value).unwrap();
        let harness = Harness::reference(Arc::new(|_, _| {
            success(tool_response(FORGED_ALIAS, "data"), "application/json")
        }))
        .await;
        let response = harness
            .request("/v1/messages", raw.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        // No decoder owns this response: a name no profile encoded passes as is.
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            tool_response(FORGED_ALIAS, "data").as_bytes()
        );
        assert_eq!(harness.captures.len(), 1);
        let request = harness.captures.get(0);
        assert_eq!(request.body.as_ref(), raw.as_slice());
        assert_eq!(request.uri, "/v1/messages");
        assert_eq!(request.header("user-agent"), CALLER_UA);
        assert!(!request
            .header("anthropic-beta")
            .contains("interleaved-thinking"));
        request.assert_auth(ACCESS_A, &harness.local_token);
        assert_eq!(harness.log(ACCOUNT_A).await.outcome.unwrap().failure, None);
        harness.assert_attempts("claude", 1, 0, 0);
        harness.assert_no_paid_effect();
    }
}

#[tokio::test]
async fn owned_json_responses_reject_forged_names_and_restore_encoded_history_names() {
    for history_only in [false, true] {
        let responder: Responder = Arc::new(move |request, _| {
            let name = if history_only {
                request.json()["messages"][1]["content"][1]["name"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            } else {
                FORGED_ALIAS.into()
            };
            success(tool_response(&name, "data"), "application/json")
        });
        let harness = Harness::reference(responder).await;
        let response = harness.post(tool_request(SHORT_TOOL)).await;
        if history_only {
            // DEF-2039 (bwllaming/bw-tools#489): the upstream saw this request's
            // history alias, so a model reusing the history-only name is
            // restored instead of failing after the upstream turn was consumed.
            assert_eq!(response.status(), 200);
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["content"][0]["name"], "retired_lookup");
            assert_eq!(body["content"][0]["id"], "stable-call-id");
            // Tool input is data: a name-shaped field inside it is never rewritten.
            assert_eq!(body["content"][0]["input"]["nested"]["name"], "data");
            assert_eq!(harness.log(ACCOUNT_A).await.outcome.unwrap().failure, None);
        } else {
            // An alias this request never encoded is an error, never a raw-name
            // fallback and never a clean empty success.
            assert_rejected_response(response).await;
            assert!(harness
                .log(ACCOUNT_A)
                .await
                .outcome
                .unwrap()
                .failure
                .is_some());
        }
        assert_eq!(harness.captures.len(), 1);
        let request = harness.captures.get(0).json();
        assert_eq!(request["tools"][0]["name"], SHORT_ALIAS);
        let history_alias = request["messages"][1]["content"][1]["name"]
            .as_str()
            .unwrap();
        assert_ne!(history_alias, "retired_lookup");
        assert!(history_alias.starts_with("mcp_T"));
        harness.assert_attempts("claude", 1, 0, 0);
        harness.assert_no_paid_effect();
    }
}

#[tokio::test]
async fn owned_sse_rejects_forged_names_and_restores_encoded_history_names() {
    for history_only in [false, true] {
        let release = Arc::new(tokio::sync::Notify::new());
        let upstream_release = release.clone();
        let responder: Responder = Arc::new(move |request, _| {
            let name = if history_only {
                request.json()["messages"][1]["content"][1]["name"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            } else {
                FORGED_ALIAS.into()
            };
            let remainder = tool_sse(&name, "data")[sse_start().len()..].to_owned();
            let release = upstream_release.clone();
            let stream = async_stream::stream! {
                yield Ok::<_, std::io::Error>(Bytes::from_static(sse_start().as_bytes()));
                // The caller first observes real HTTP 200 headers. A bad
                // provider frame must subsequently fail the BODY, not race
                // an unrelated incomplete-header/connect error.
                release.notified().await;
                for chunk in remainder.as_bytes().chunks(3) {
                    yield Ok(Bytes::copy_from_slice(chunk));
                }
            };
            success(Body::from_stream(stream), "text/event-stream")
        });
        let harness = Harness::reference(responder).await;
        let mut body = tool_request(SHORT_TOOL);
        body["stream"] = json!(true);
        let response = harness.post(body).await;
        assert_eq!(response.status(), 200);
        release.notify_one();
        if history_only {
            // DEF-2039 (bwllaming/bw-tools#489): an encoded history alias decodes
            // lazily in the stream and the provider's own terminal is kept.
            let text = response.text().await.unwrap();
            assert_eq!(harness.captures.len(), 1);
            let request = harness.captures.get(0).json();
            let history_alias = request["messages"][1]["content"][1]["name"]
                .as_str()
                .unwrap();
            assert_ne!(history_alias, "retired_lookup");
            assert!(text.contains("\"name\":\"retired_lookup\""));
            assert!(!text.contains(history_alias));
            assert!(text.contains("message_stop"));
            let outcome = harness.log(ACCOUNT_A).await.outcome.unwrap();
            assert_eq!(outcome.failure, None);
            assert_eq!(outcome.semantic_terminal, SseSemanticTerminal::Completed);
        } else {
            // A never-encoded alias fails the body without an invented terminal.
            let partial = assert_rejected_response(response).await;
            assert!(!String::from_utf8_lossy(&partial).contains("message_stop"));
            assert!(!String::from_utf8_lossy(&partial).contains("[DONE]"));
            assert_eq!(harness.captures.len(), 1);
            let outcome = harness.log(ACCOUNT_A).await.outcome.unwrap();
            assert!(outcome.failure.is_some());
            assert_ne!(outcome.semantic_terminal, SseSemanticTerminal::Completed);
        }
        harness.assert_attempts("claude", 1, 0, 0);
        harness.assert_no_paid_effect();
    }
}

#[tokio::test]
async fn upstream_truncation_and_transport_error_cannot_become_a_synthetic_success_terminal() {
    for transport_error in [false, true] {
        let release = Arc::new(tokio::sync::Notify::new());
        let upstream_release = release.clone();
        let responder: Responder = Arc::new(move |_, _| {
            let release = upstream_release.clone();
            let stream = async_stream::stream! {
                yield Ok::<_, std::io::Error>(Bytes::from_static(sse_start().as_bytes()));
                release.notified().await;
                if transport_error {
                    yield Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "synthetic provider body failure"));
                }
            };
            success(Body::from_stream(stream), "text/event-stream")
        });
        let harness = Harness::reference(responder).await;
        let mut body = tool_request(SHORT_TOOL);
        body["stream"] = json!(true);
        let mut response = harness.post(body).await;
        assert_eq!(response.status(), 200);
        release.notify_one();
        let mut output = Vec::new();
        let mut body_error = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => output.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(error) => {
                    assert!(!error.is_timeout());
                    assert!(error.is_body() || error.is_decode());
                    body_error = true;
                    break;
                }
            }
        }
        assert!(String::from_utf8_lossy(&output).contains("message_start"));
        assert!(!String::from_utf8_lossy(&output).contains("message_stop"));
        assert!(!String::from_utf8_lossy(&output).contains("[DONE]"));
        if transport_error {
            assert!(body_error, "preserve the provider body error");
        }
        let log = harness.log(ACCOUNT_A).await;
        let outcome = log.outcome.unwrap();
        assert_ne!(outcome.semantic_terminal, SseSemanticTerminal::Completed);
        assert!(outcome.failure.is_some());
        if transport_error {
            assert!(!outcome.clean_eof);
        }
        harness.assert_attempts("claude", 1, 0, 0);
        harness.assert_no_paid_effect();
    }
}

#[tokio::test]
async fn caller_cancellation_releases_the_actual_response_owner_and_local_admission() {
    let responder: Responder = Arc::new(|_, index| {
        if index != 0 {
            return success(SUCCESS, "application/json");
        }
        let stream = futures_util::stream::once(async {
            Ok::<_, std::io::Error>(Bytes::from_static(sse_start().as_bytes()))
        })
        .chain(futures_util::stream::pending());
        success(Body::from_stream(stream), "text/event-stream")
    });
    let harness = Harness::start(
        vec![oauth_account(ACCOUNT_A, ACCESS_A)],
        responder,
        |config, _| {
            reference(config);
            config
                .pools
                .claude
                .traffic_control
                .initial_account_concurrency = 1;
            config.pools.claude.traffic_control.max_account_concurrency = 1;
        },
    )
    .await;
    let mut body = tool_request(SHORT_TOOL);
    body["stream"] = json!(true);
    let mut response = harness.post(body).await;
    assert_eq!(response.status(), 200);
    let first = response
        .chunk()
        .await
        .unwrap()
        .expect("provider startup must reach the caller");
    assert!(std::str::from_utf8(&first)
        .unwrap()
        .contains("message_start"));
    drop(response);
    let log = harness.log(ACCOUNT_A).await;
    let outcome = log.outcome.unwrap();
    assert_eq!(outcome.failure, Some(FailureKind::Delivery));
    assert_eq!(outcome.consumer_cancelled, Some(true));
    assert_ne!(outcome.semantic_terminal, SseSemanticTerminal::Completed);
    // This is the app's real control surface, not a global/codec semaphore.
    let status: Value = harness
        .client
        .get(format!("{}/status", harness.proxy.url()))
        .header("x-api-key", &harness.local_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let account = status["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|account| account["name"] == ACCOUNT_A)
        .unwrap();
    // The status producer intentionally uses a legacy bare-account rollup for
    // Anthropic, whose actual limiter is family-keyed; it publishes null here.
    assert_eq!(account["admission"], Value::Null);
    assert_eq!(status["pressure"]["in_flight"], 0);
    assert_eq!(status["pressure"]["admission_outstanding"], 0);
    harness.assert_attempts("claude", 1, 0, 0);
    // Prove the real sole family slot was returned, not merely that a missing
    // JSON field happened to look idle. A leak makes this a local 429/no forward.
    let followup = harness.post(messages()).await;
    assert_eq!(followup.status(), 200);
    assert_eq!(followup.text().await.unwrap(), SUCCESS);
    assert_eq!(harness.captures.len(), 2);
    harness.assert_attempts("claude", 2, 0, 0);
    harness.assert_no_paid_effect();
}
