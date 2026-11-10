//! Shared harness for the Lanes 2.0 plan-lane D4 proofs (QI-02 managed run,
//! QI-03 included-only, QI-08 ingress pressure; TI §5, §7, §11).
//!
//! * A counting RECORDING upstream bound BEFORE the app under test, so "zero
//!   hits" is the upstream's own observation, never "not listening yet".
//! * The real combined app (`create_app_with_state_tokens_runtime_and_execution_authority`)
//!   served over loopback TCP with an injected `LanesBindingAuthority` the
//!   test keeps a handle on (revoke, pause, fence while the app serves) and a
//!   caller-owned `Runtime` whose ingress ledger the test reads.
//! * A LanesGrant/1 issuer and a raw HTTP/1.1 client for partial,
//!   declared-length and chunked uploads.
//! * Every listener authenticates (`server.remote_key` = [`CLIENT_TOKEN`];
//!   the other accepted credential is the pool's managed local token), so a
//!   credential reference is the one the listener ACCEPTED, never a
//!   self-asserted header. Subscription accounts are seeded with fresh,
//!   low-utilization rate-limit evidence (INT-05 treats missing evidence as
//!   billable); `App::serve_with` opts out to prove that fail-closed path.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::Router;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use throttle::config::{AccountConfig, ApiOverflowConfig, Config, PoolsConfig, ServerConfig};
use throttle::credential::Credential;
use throttle::execution_grant::{
    lanes_credential_ref, LanesBindingAuthority, LanesGrantClaims, LanesGrantSigner,
    LanesGrantVerifier, LanesSpendPosture, SharedExecutionAuthority, LANES_BINDING_HEADER,
    LANES_GRANT_AUDIENCE, LANES_GRANT_SCHEMA, LANES_GRANT_VERSION,
};
use throttle::ingress_manifest::{IngressManifest, IngressSnapshot};
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::proxy::{create_app_with_state_tokens_runtime_and_execution_authority, Runtime};
use throttle::state::{RateLimitInfo, StateStore};
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

pub const CODEX_PATH: &str = "/backend-api/codex/responses";
pub const MODELS_PATH: &str = "/backend-api/codex/models";
/// The path a Codex `openai-api` (paid overflow) account is forwarded on.
pub const PAID_PATH: &str = "/v1/responses";
pub const PAID_KEY: &str = "sk-lanes-d4-paid-fixture";
pub const SUB_ONE: &str = "sub-one-access-token";
pub const SUB_TWO: &str = "sub-two-access-token";
/// The client credential a Lanes-managed harness presents. Every fixture
/// listener's `server.remote_key`, so the listener ACCEPTS it.
pub const CLIENT_TOKEN: &str = "lanes-d4-managed-client";
pub const SUB_MODEL: &str = "gpt-6-astra";
pub const PAID_MODEL: &str = "gpt-5.4";
/// The Claude pool's native path, its OpenAI compatibility path and model.
pub const MESSAGES_PATH: &str = "/v1/messages";
pub const COMPAT_PATH: &str = "/v1/chat/completions";
pub const CLAUDE_MODEL: &str = "claude-sonnet-4-6";
pub const CLAUDE_SUB_ONE: &str = "claude-sub-one-access-token";
pub const CLAUDE_SUB_TWO: &str = "claude-sub-two-access-token";

/// Another credential the Codex listener accepts: the install's managed
/// local Codex token (unbound unless a test says otherwise).
pub fn other_token() -> &'static str {
    tokens()
        .for_pool("codex")
        .expect("the synthetic install has a Codex token")
}

/// Another credential the Claude listener accepts: the managed local Claude
/// token (sent as `x-api-key`).
pub fn claude_other_token() -> &'static str {
    tokens()
        .for_pool("claude")
        .expect("the synthetic install has a Claude token")
}

pub const ROOT_GRANT: &str = "11111111-1111-4111-8111-111111111111";
pub const CHILD_GRANT: &str = "22222222-2222-4222-8222-222222222222";
pub const OTHER_GRANT: &str = "33333333-3333-4333-8333-333333333333";
pub const PRINCIPAL: &str = "principal-d4";
pub const WORKSPACE: &str = "ws-d4";
pub const PROJECT: &str = "project-d4";
pub const RUN: &str = "run-d4-0001";
pub const LANE: &str = "lanes/ws-d4/lane-a";
pub const CHILD_LANE: &str = "lanes/ws-d4/lane-b";
pub const OWNER_EPOCH: u64 = 3;
pub const NATIVE_GENERATION: u64 = 5;
pub const POLICY_REVISION: u64 = 7;

pub const KIB: usize = 1024;

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

// ---------------------------------------------------------------------------
// Recording upstream
// ---------------------------------------------------------------------------

/// One request the upstream received.
#[derive(Clone, Debug)]
pub struct Seen {
    pub ordinal: usize,
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub api_key: Option<String>,
    pub header_names: Vec<String>,
    pub model: Option<String>,
    /// The exact body bytes the upstream received.
    pub body: axum::body::Bytes,
}

impl Seen {
    pub fn is_paid(&self) -> bool {
        let paid_bearer = format!("Bearer {PAID_KEY}");
        self.path == PAID_PATH
            || self.authorization.as_deref() == Some(paid_bearer.as_str())
            || self.api_key.as_deref() == Some(PAID_KEY)
    }
}

/// What the upstream answers for one request.
pub type Script = Arc<dyn Fn(&Seen) -> Response + Send + Sync>;

pub struct Recorder {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl Recorder {
    pub async fn bind(script: Script) -> Self {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind recorder");
        let url = format!("http://{}", listener.local_addr().expect("recorder addr"));
        let log = Arc::clone(&seen);
        let app = Router::new().fallback(move |request: Request| {
            let log = Arc::clone(&log);
            let script = Arc::clone(&script);
            async move {
                let (parts, body) = request.into_parts();
                let bytes = axum::body::to_bytes(body, 64 << 20)
                    .await
                    .unwrap_or_default();
                let parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
                let seen = {
                    let mut log = log.lock().unwrap();
                    let seen = Seen {
                        ordinal: log.len() + 1,
                        method: parts.method.as_str().to_owned(),
                        path: parts.uri.path().to_owned(),
                        authorization: parts
                            .headers
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned),
                        api_key: parts
                            .headers
                            .get("x-api-key")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned),
                        header_names: parts
                            .headers
                            .keys()
                            .map(|name| name.as_str().to_owned())
                            .collect(),
                        model: parsed
                            .as_ref()
                            .and_then(|value| value.get("model"))
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        body: bytes.clone(),
                    };
                    log.push(seen.clone());
                    seen
                };
                script(&seen)
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("recorder serves");
        });
        Self {
            url,
            seen,
            _task: task,
        }
    }

    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn hits(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn paid_hits(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.is_paid())
            .count()
    }
}

pub fn codex_sse(model: &str) -> String {
    format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_d4\",\"status\":\"in_progress\"}}}}\n\n\
event: response.output_item.done\ndata: {{\"type\":\"response.output_item.done\",\"item\":{{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"msg_d4\",\"content\":[{{\"type\":\"output_text\",\"text\":\"ok\"}}]}}}}\n\n\
event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_d4\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"{model}\",\"usage\":{{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}}}}\n\n"
    )
}

pub fn sse_ok(seen: &Seen) -> Response {
    let model = seen.model.clone().unwrap_or_else(|| SUB_MODEL.to_owned());
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from(codex_sse(&model)))
        .expect("sse")
}

pub fn status(code: u16, retry_after: Option<u64>) -> Response {
    let mut builder = Response::builder()
        .status(code)
        .header("content-type", "application/json");
    if let Some(seconds) = retry_after {
        builder = builder.header("retry-after", seconds.to_string());
    }
    builder
        .body(Body::from(
            json!({"error": {"message": "fixture refusal", "type": "server_error"}}).to_string(),
        ))
        .expect("status")
}

/// A successful Anthropic Messages answer naming the requested model.
pub fn anthropic_ok(seen: &Seen) -> Response {
    let model = seen
        .model
        .clone()
        .unwrap_or_else(|| CLAUDE_MODEL.to_owned());
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "id": "msg_d4",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 4, "output_tokens": 1}
            })
            .to_string(),
        ))
        .expect("anthropic json")
}

/// Every model route answers success; GET models answers a model list.
pub fn always_ok() -> Script {
    Arc::new(|seen: &Seen| {
        if seen.path == MESSAGES_PATH {
            anthropic_ok(seen)
        } else if seen.method == "GET" {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"models": [{"slug": SUB_MODEL}]}).to_string(),
                ))
                .expect("models")
        } else {
            sse_ok(seen)
        }
    })
}

// ---------------------------------------------------------------------------
// Config and app
// ---------------------------------------------------------------------------

pub fn subscription(name: &str, token: &str, upstream: &str) -> AccountConfig {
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
            refresh_token: "refresh-fixture".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: Some(format!("{name}-id")),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream.to_owned()),
        model: None,
    }
}

pub fn paid(name: &str, upstream: &str) -> AccountConfig {
    let mut account = subscription(name, "unused", upstream);
    account.provider = Provider::OpenAIApi;
    account.plan_type = "api-overflow".into();
    account.credential = Some(Credential::Apikey {
        key: PAID_KEY.into(),
    });
    account
}

pub fn overflow_for(account: &str) -> ApiOverflowConfig {
    ApiOverflowConfig {
        enabled: true,
        account: Some(account.to_owned()),
        daily_budget_usd: 100.0,
        budget_explicit: true,
        warmup_requests: 0,
        warmup_ms: 0,
        max_output_tokens: 64,
        reservation_output_tokens: 32,
        ..ApiOverflowConfig::default()
    }
}

/// An Anthropic OAuth subscription account (Claude pool).
pub fn claude_subscription(name: &str, token: &str, upstream: &str) -> AccountConfig {
    let mut account = subscription(name, token, upstream);
    account.provider = Provider::Anthropic;
    account.plan_type = "max".into();
    if let Some(Credential::Oauth(oauth)) = account.credential.as_mut() {
        oauth.chatgpt_account_id = None;
    }
    account
}

/// The Claude pool's paid `anthropic-api` overflow account.
pub fn claude_paid(name: &str, upstream: &str) -> AccountConfig {
    let mut account = paid(name, upstream);
    account.provider = Provider::AnthropicApi;
    account
}

/// A Claude-pool config. `overflow` names the paid overflow account, if any.
pub fn claude_config(
    upstream: &str,
    accounts: Vec<AccountConfig>,
    overflow: Option<&str>,
) -> Config {
    let mut config = codex_config(accounts, overflow);
    config.server.upstream_url = upstream.to_owned();
    config.server.routing_strategy = throttle::config::RoutingStrategy::Carousel;
    config.pools.codex.overflow = ApiOverflowConfig::default();
    config.pools.claude.overflow = config.api_overflow.clone();
    config.pools.claude.traffic_control.queue_wait_ms = 300;
    config
}

/// A Codex-pool config. `overflow` names the paid overflow account, if any.
/// The listener authenticates: `server.remote_key` is [`CLIENT_TOKEN`].
pub fn codex_config(accounts: Vec<AccountConfig>, overflow: Option<&str>) -> Config {
    let api_overflow = overflow.map(overflow_for).unwrap_or_default();
    let mut pools = PoolsConfig::default();
    pools.codex.overflow = api_overflow.clone();
    pools.codex.traffic_control.queue_wait_ms = 300;
    Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            max_startup_wait_ms: 0,
            remote_key: Some(CLIENT_TOKEN.to_owned()),
            ..ServerConfig::default()
        },
        accounts,
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow,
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

/// Declare `token` bound to managed Lanes runs in `[server.lanes_binding]`.
pub fn manage(config: &mut Config, token: &str) {
    config
        .server
        .lanes_binding
        .managed_credentials
        .insert(lanes_credential_ref(token.as_bytes()));
    config
        .server
        .lanes_binding
        .validate_for_listener(config.server.remote_key.is_some())
        .expect("valid binding config");
}

/// Fresh, low-utilization provider evidence for one subscription account:
/// INT-05 judges a subscription attempt included only on such evidence.
pub fn fresh_rate_limits() -> RateLimitInfo {
    let now_ms = now() * 1_000;
    RateLimitInfo {
        utilization_5h: Some(0.1),
        reset_5h: Some(now() + 3_600),
        status_5h: Some("allowed".to_owned()),
        utilization_7d: Some(0.1),
        reset_7d: Some(now() + 86_400),
        status_7d: Some("allowed".to_owned()),
        utilization_7d_oi: Some(0.1),
        reset_7d_oi: Some(now() + 86_400),
        status_7d_oi: Some("allowed".to_owned()),
        updated_ms: now_ms,
        ..RateLimitInfo::default()
    }
}

/// How [`App::serve_with`] builds the app.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    /// Seed every OAuth subscription account with [`fresh_rate_limits`].
    pub seed_rate_limits: bool,
    /// Point `/v1/chat/completions` at the app's own authority (the
    /// in-process self-loopback).
    pub self_loopback: bool,
    /// Point `/v1/chat/completions` at this EXTERNAL Anthropic endpoint (the
    /// bring-your-own passthrough) instead.
    pub external_compat: Option<String>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            seed_rate_limits: true,
            self_loopback: false,
            external_compat: None,
        }
    }
}

pub fn with_ingress(config: &mut Config, manifest: IngressManifest) {
    manifest.validate().expect("valid test manifest");
    config.server.ingress = manifest;
}

/// One synthetic install per test process.
pub fn tokens() -> &'static ManagedLocalClientTokens {
    static TOKENS: OnceLock<ManagedLocalClientTokens> = OnceLock::new();
    TOKENS.get_or_init(|| {
        let install = tempfile::tempdir().expect("tempdir");
        let paths = RuntimePaths::from_roots(
            &PRODUCTION_IDENTITY,
            install.path().join("config"),
            install.path().join("data"),
        );
        ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).expect("tokens")
    })
}

pub struct App {
    pub url: String,
    pub addr: SocketAddr,
    pub runtime: Arc<Runtime>,
    pub state: StateStore,
    _task: tokio::task::JoinHandle<()>,
}

impl App {
    pub async fn serve(config: Config, authority: Option<SharedExecutionAuthority>) -> Self {
        Self::serve_with(config, authority, ServeOptions::default()).await
    }

    pub async fn serve_with(
        mut config: Config,
        authority: Option<SharedExecutionAuthority>,
        options: ServeOptions,
    ) -> Self {
        let runtime = Arc::new(Runtime::new());
        let state = StateStore::new_empty();
        if options.seed_rate_limits {
            for account in &config.accounts {
                let oauth = matches!(account.credential, Some(Credential::Oauth(_)));
                if oauth
                    && matches!(
                        account.provider,
                        Provider::OpenAI | Provider::Anthropic | Provider::Kimi
                    )
                {
                    state.update_rate_limits(&account.name, fresh_rate_limits());
                }
            }
        }
        // Bound first, so the self-loopback can name the app's own authority.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
        let addr = listener.local_addr().expect("app addr");
        let anthropic_base_url = if options.self_loopback {
            config.server.port = addr.port();
            Some(format!("http://127.0.0.1:{}", addr.port()))
        } else {
            options.external_compat.clone()
        };
        let (router, _, _) = create_app_with_state_tokens_runtime_and_execution_authority(
            config,
            state.clone(),
            tokens(),
            &runtime,
            authority,
            anthropic_base_url,
        )
        .expect("app");
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("app serves");
        });
        Self {
            url: format!("http://{addr}"),
            addr,
            runtime,
            state,
            _task: task,
        }
    }

    pub fn ingress(&self) -> IngressSnapshot {
        self.runtime
            .ingress_snapshot()
            .expect("the app state built the ingress governor")
    }

    /// Poll the ingress ledger until `ready` holds (at most `wait`).
    pub async fn ingress_until(
        &self,
        wait: Duration,
        ready: impl Fn(&IngressSnapshot) -> bool,
    ) -> IngressSnapshot {
        let deadline = Instant::now() + wait;
        loop {
            let snapshot = self.ingress();
            if ready(&snapshot) || Instant::now() >= deadline {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub async fn post(
        &self,
        path: &str,
        body: Value,
        token: Option<&str>,
        grant: Option<&str>,
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .post(format!("{}{path}", self.url))
            .json(&body);
        if let Some(token) = token {
            request = if path == MESSAGES_PATH {
                request.header("x-api-key", token)
            } else {
                request.header("authorization", format!("Bearer {token}"))
            };
        }
        if let Some(grant) = grant {
            request = request.header(LANES_BINDING_HEADER, grant);
        }
        request.send().await.expect("app answers")
    }

    /// A POST with exactly these extra headers (decoys, split credentials).
    pub async fn post_headers(
        &self,
        path: &str,
        body: Value,
        headers: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .post(format!("{}{path}", self.url))
            .json(&body);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.expect("app answers")
    }

    /// A Claude Messages request presenting `api_key` as `x-api-key`.
    pub async fn claude(
        &self,
        model: &str,
        api_key: Option<&str>,
        grant: Option<&str>,
    ) -> reqwest::Response {
        let mut headers = Vec::new();
        if let Some(key) = api_key {
            headers.push(("x-api-key", key));
        }
        if let Some(grant) = grant {
            headers.push((LANES_BINDING_HEADER, grant));
        }
        self.post_headers(
            MESSAGES_PATH,
            json!({
                "model": model,
                "max_tokens": 8,
                "messages": [{"role": "user", "content": "hi"}]
            }),
            &headers,
        )
        .await
    }

    pub async fn codex(
        &self,
        model: &str,
        token: Option<&str>,
        grant: Option<&str>,
    ) -> reqwest::Response {
        self.post(
            CODEX_PATH,
            json!({"model": model, "stream": true, "input": "hi"}),
            token,
            grant,
        )
        .await
    }
}

/// `(status, x-throttle-refusal, JSON body)` of a response.
pub async fn refusal(response: reqwest::Response) -> (u16, Option<String>, Value) {
    let status = response.status().as_u16();
    let code = response
        .headers()
        .get("x-throttle-refusal")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.bytes().await.expect("body");
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&body).into_owned()}));
    (status, code, value)
}

// ---------------------------------------------------------------------------
// LanesGrant/1 issuer
// ---------------------------------------------------------------------------

pub fn signer() -> LanesGrantSigner {
    LanesGrantSigner::from_seed([11; 32])
}

pub fn foreign_signer() -> LanesGrantSigner {
    LanesGrantSigner::from_seed([12; 32])
}

/// A ready authority: its (empty) fence replay is complete.
pub fn authority() -> Arc<LanesBindingAuthority> {
    let authority = Arc::new(LanesBindingAuthority::new(
        LanesGrantVerifier::new(signer().verifying_key_bytes()).expect("verifier"),
    ));
    assert!(authority.complete_fence_replay());
    authority
}

pub fn shared(authority: &Arc<LanesBindingAuthority>) -> Option<SharedExecutionAuthority> {
    let shared: SharedExecutionAuthority = authority.clone();
    Some(shared)
}

/// A root grant for `RUN` on `LANE`, presented with `CLIENT_TOKEN`.
pub fn root_claims(spend: LanesSpendPosture, models: &[&str]) -> LanesGrantClaims {
    let now = now();
    LanesGrantClaims {
        schema: LANES_GRANT_SCHEMA.to_owned(),
        version: LANES_GRANT_VERSION,
        issuer: signer().key_id().to_owned(),
        audience: LANES_GRANT_AUDIENCE.to_owned(),
        grant_id: ROOT_GRANT.to_owned(),
        principal: PRINCIPAL.to_owned(),
        acting_lane: LANE.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        project_id: PROJECT.to_owned(),
        run_id: RUN.to_owned(),
        owner_epoch: OWNER_EPOCH,
        native_generation: NATIVE_GENERATION,
        lineage: Vec::new(),
        parent: None,
        policy_revision: POLICY_REVISION,
        policy_horizon: now + 1_800,
        allowed_routes: [CODEX_PATH, MODELS_PATH, "/v1/messages"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        allowed_models: models.iter().map(|model| (*model).to_owned()).collect(),
        spend,
        spend_authority_ref: None,
        concurrency_authority_ref: None,
        credential_ref: lanes_credential_ref(CLIENT_TOKEN.as_bytes()),
        issued_at: now,
        not_before: now,
        expires_at: now + 900,
    }
}

/// `claims` re-bound to the client credential `token`.
pub fn bound_to(mut claims: LanesGrantClaims, token: &str) -> LanesGrantClaims {
    claims.credential_ref = lanes_credential_ref(token.as_bytes());
    claims
}

/// An OpenAI chat-completions body naming `model`.
pub fn chat_body(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

/// A child of `parent` (whose carrier is `parent_token`) on `CHILD_LANE`.
pub fn child_claims(
    parent: &LanesGrantClaims,
    parent_token: &str,
    grant_id: &str,
) -> LanesGrantClaims {
    let mut child = parent.clone();
    child.grant_id = grant_id.to_owned();
    child.acting_lane = CHILD_LANE.to_owned();
    child.native_generation = 1;
    child.lineage = parent.lineage.clone();
    child.lineage.push(parent.grant_id.clone());
    child.parent = Some(parent_token.to_owned());
    child
}

pub fn sign(claims: &LanesGrantClaims) -> String {
    signer().sign(claims).expect("signed Lanes grant")
}

// ---------------------------------------------------------------------------
// Raw HTTP/1.1 uploads
// ---------------------------------------------------------------------------

/// A raw upload whose body the test feeds (or withholds) byte by byte.
pub struct RawUpload {
    stream: TcpStream,
}

#[derive(Debug, Clone)]
pub struct RawResponse {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<String> {
        let wanted = format!("{}:", name.to_ascii_lowercase());
        self.head.lines().find_map(|line| {
            line.to_ascii_lowercase()
                .starts_with(&wanted)
                .then(|| line[wanted.len()..].trim().to_owned())
        })
    }

    pub fn refusal(&self) -> Option<String> {
        self.header("x-throttle-refusal")
    }
}

impl RawUpload {
    /// Send the request head; `content_length` `None` = chunked.
    pub async fn start(
        addr: SocketAddr,
        path: &str,
        token: &str,
        content_length: Option<usize>,
    ) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\nauthorization: Bearer {token}\r\n"
        );
        match content_length {
            Some(length) => head.push_str(&format!("content-length: {length}\r\n")),
            None => head.push_str("transfer-encoding: chunked\r\n"),
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await.expect("head");
        stream.flush().await.expect("flush");
        Self { stream }
    }

    /// Raw body bytes (declared-length mode). Write errors or a stalled
    /// write after the server answered and stopped reading are expected and
    /// ignored (bounded, so a refused upload can never hang the test).
    pub async fn send(&mut self, bytes: &[u8]) {
        self.write(bytes).await;
    }

    /// One chunked-encoding frame.
    pub async fn send_chunk(&mut self, bytes: &[u8]) {
        let mut frame = format!("{:x}\r\n", bytes.len()).into_bytes();
        frame.extend_from_slice(bytes);
        frame.extend_from_slice(b"\r\n");
        self.write(&frame).await;
    }

    pub async fn finish_chunks(&mut self) {
        self.write(b"0\r\n\r\n").await;
    }

    async fn write(&mut self, bytes: &[u8]) {
        let stream = &mut self.stream;
        let _ = tokio::time::timeout(Duration::from_secs(5), async move {
            if stream.write_all(bytes).await.is_ok() {
                let _ = stream.flush().await;
            }
        })
        .await;
    }

    /// The response, if one arrives within `wait` (head plus a
    /// content-length body, or whatever arrived before EOF/deadline).
    pub async fn response_within(&mut self, wait: Duration) -> Option<RawResponse> {
        let deadline = Instant::now() + wait;
        let mut buffer = Vec::new();
        loop {
            if let Some(response) = parse_complete(&buffer) {
                return Some(response);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout(remaining, self.stream.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
        parse_partial(&buffer)
    }
}

fn split_head(buffer: &[u8]) -> Option<(String, Vec<u8>)> {
    let end = buffer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    Some((head, buffer[end + 4..].to_vec()))
}

fn status_of(head: &str) -> Option<u16> {
    head.split_whitespace().nth(1)?.parse().ok()
}

fn parse_complete(buffer: &[u8]) -> Option<RawResponse> {
    let (head, body) = split_head(buffer)?;
    let response = RawResponse {
        status: status_of(&head)?,
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let length: usize = response.header("content-length")?.parse().ok()?;
    (body.len() >= length).then_some(response)
}

fn parse_partial(buffer: &[u8]) -> Option<RawResponse> {
    let (head, body) = split_head(buffer)?;
    Some(RawResponse {
        status: status_of(&head)?,
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// A JSON body of exactly `len` bytes (`len` >= 64) naming `model`.
pub fn json_body_of_len(model: &str, len: usize) -> Vec<u8> {
    let prefix = format!("{{\"model\":\"{model}\",\"stream\":true,\"input\":\"");
    let suffix = "\"}";
    let fill = len - prefix.len() - suffix.len();
    let mut body = Vec::with_capacity(len);
    body.extend_from_slice(prefix.as_bytes());
    body.extend(std::iter::repeat_n(b'x', fill));
    body.extend_from_slice(suffix.as_bytes());
    body
}

/// Global ordinal source for unique grant ids in loops.
pub fn next_ordinal() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    NEXT.fetch_add(1, Ordering::SeqCst)
}
