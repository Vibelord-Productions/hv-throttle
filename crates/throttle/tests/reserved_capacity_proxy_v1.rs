//! Live reserved-capacity v1 control and dispatch path.
//!
//! The test drives the production combined router over TCP, and that router
//! drives a second TCP listener standing in for the two paid API providers.
//! Assertions are made on what actually reached the upstream socket, so a
//! fixture cannot bypass route binding, authentication replacement, output-cap
//! insertion, the durable SUBMITTING boundary, or terminal usage parsing.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::{stream, StreamExt};
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, Config, ReservedCapacityConfig, ReservedCapacityPoolConfig, ServerConfig,
};
use throttle::credential::Credential;
use throttle::monitor::client::{spawn_poller, Fetched};
use throttle::oauth::OAuthCredential;
use throttle::plan_health::PlanHealth;
use throttle::pricing::{strict_api_cost_micros_at, TokenSpend};
use throttle::provider::Provider;
use throttle::proxy::{
    create_control_app_with_reserved_capacity, create_proxy_app_with_reserved_capacity, Runtime,
};
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state_and_reserved_capacity;
use throttle::reserved_capacity::{
    unix_ms_to_rfc3339, BookingResource, CapabilitiesResponse, CapabilityStatus,
    CreateBookingRequest, DispatchResource, DispatchState, ErrorCode, ProjectionLimits,
    RequestDigest, ReservedCapacityPolicy, ReservedCapacityService, ReservedCredentials,
    ReservedPoolPolicy, ReservedProvider, BOOKING_SCHEMA_V1,
};
use throttle::state::{now_ms_pub, RateLimitInfo, StateStore};

const CONTROL_KEY: &str = "reserved-control-fixture-key";
const ANTHROPIC_KEY: &str = "reserved-anthropic-upstream-fixture";
const OPENAI_KEY: &str = "reserved-openai-upstream-fixture";
const CALLER_BEARER: &str = "caller-auth-must-not-reach-upstream";
const PROVIDER_AUTH_HEADER_SECRET: &str = "provider-auth-header-secret-fixture";
const PROVIDER_REJECTION_SECRET: &str = "provider-private-rejection-fixture";
const EPOCH_SECS: u64 = 3_600;
const EXTREME_OUTPUT_TOKENS: u64 = 700_000_000_000_000_000;
const BEST_EFFORT_FULFILLMENT: &str = "provider-best-effort; no rate-limit, throughput, latency, availability, queue-position, or SLA guarantee";

static UPSTREAM_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type SecretArtifact = (String, Vec<u8>);

fn fixture_secret_bytes() -> [&'static [u8]; 2] {
    [ANTHROPIC_KEY.as_bytes(), OPENAI_KEY.as_bytes()]
}

/// Return only artifact labels and fixed fixture ordinals. A failure report
/// must never echo the credential bytes it found.
fn fixture_secret_hits(artifacts: &[SecretArtifact]) -> Vec<(String, usize)> {
    let needles = fixture_secret_bytes();
    let mut hits = Vec::new();
    for (label, bytes) in artifacts {
        for (fixture_index, needle) in needles.iter().enumerate() {
            if bytes.windows(needle.len()).any(|window| window == *needle) {
                hits.push((label.clone(), fixture_index));
            }
        }
    }
    hits
}

fn contains_fixture_secret(bytes: &[u8], fixture_index: usize) -> bool {
    let needle = fixture_secret_bytes()[fixture_index];
    bytes.windows(needle.len()).any(|window| window == needle)
}

fn serialized_headers(headers: &HeaderMap) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, value) in headers {
        bytes.extend_from_slice(name.as_str().as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(b'\n');
    }
    bytes
}

fn sqlite_artifacts(database: &Path) -> Vec<SecretArtifact> {
    let mut wal_name = database.as_os_str().to_os_string();
    wal_name.push("-wal");
    let mut shm_name = database.as_os_str().to_os_string();
    shm_name.push("-shm");
    [
        ("reserved sqlite database", database.to_path_buf()),
        ("reserved sqlite wal", PathBuf::from(wal_name)),
        ("reserved sqlite shm", PathBuf::from(shm_name)),
    ]
    .into_iter()
    .map(|(label, path)| {
        assert!(
            path.is_file(),
            "{label} was absent, making the scan vacuous"
        );
        let bytes = std::fs::read(path).expect("read dedicated reserved SQLite artifact");
        assert!(
            !bytes.is_empty(),
            "{label} was empty, making the scan vacuous"
        );
        (label.to_owned(), bytes)
    })
    .collect()
}

#[derive(Clone)]
struct TraceWriter(Arc<Mutex<Vec<u8>>>);

impl Write for TraceWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_traces() -> Arc<Mutex<Vec<u8>>> {
    static CAPTURE: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    CAPTURE
        .get_or_init(|| {
            let bytes = Arc::new(Mutex::new(Vec::new()));
            let writer = bytes.clone();
            let subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || TraceWriter(writer.clone()))
                .finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("install reserved fixture trace capture");
            bytes
        })
        .clone()
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "throttle-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create reserved proxy scratch directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct EnvRestore(Vec<(&'static str, Option<OsString>)>);

impl EnvRestore {
    fn set(values: &[(&'static str, &str)]) -> Self {
        let previous = values
            .iter()
            .map(|(name, value)| {
                let previous = std::env::var_os(name);
                std::env::set_var(name, value);
                (*name, previous)
            })
            .collect();
        Self(previous)
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (name, value) in self.0.drain(..).rev() {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

struct TestServer {
    address: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("read test listener address");
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
                .expect("serve test router");
        });
        Self {
            address,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        self.task.await.expect("join test server");
    }
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

#[derive(Clone, Default)]
struct Captures {
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    cancellation_seen: Arc<tokio::sync::Notify>,
    cancellation_release: Arc<tokio::sync::Notify>,
}

impl Captures {
    fn push(&self, request: CapturedRequest) {
        self.requests.lock().unwrap().push(request);
    }

    fn all(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn len(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn clear(&self) {
        self.requests.lock().unwrap().clear();
    }
}

/// Deliberately hostile provider response: credential-shaped names carry one
/// independent secret while otherwise-safe headers reflect both exact fixed
/// keys, including the key belonging to the provider not selected for this
/// request. The unrelated request-id control proves the relay is filtering
/// rather than dropping all provider metadata. Connection-nominated fields
/// exercise the HTTP hop boundary in the same real upstream path.
fn provider_success(payload: Value, provider_key: &'static str) -> Response {
    assert_ne!(
        provider_key, PROVIDER_AUTH_HEADER_SECRET,
        "header-name and exact-value canaries must stay independent"
    );
    let mut response = Json(payload).into_response();
    response.headers_mut().insert(
        "authorization",
        format!("Bearer {PROVIDER_AUTH_HEADER_SECRET}")
            .parse()
            .expect("fixture authorization header"),
    );
    for name in [
        "authentication",
        "x-authentication",
        "x-api-key",
        "api-key",
        "anthropic-api-key",
        "openai-api-key",
        "x-anthropic-api-key",
        "x-openai-api-key",
        "x-api-token",
        "x-auth-token",
        "x-access-token",
        "x-client-secret",
        "x-secret-key",
        "subscription-key",
        "auth-token",
        "access-token",
        "x-apikey",
        "vendor-authtoken",
        "x-accesstoken",
        "x-authorization",
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(PROVIDER_AUTH_HEADER_SECRET));
    }
    let other_provider_key = match provider_key {
        ANTHROPIC_KEY => OPENAI_KEY,
        OPENAI_KEY => ANTHROPIC_KEY,
        _ => panic!("provider fixture must select one configured fixed key"),
    };
    for reflected_key in [provider_key, other_provider_key] {
        let reflection_name = HeaderName::from_bytes(
            format!("x-reflection-{}", uuid::Uuid::new_v4().simple()).as_bytes(),
        )
        .expect("runtime-generated reflection header name");
        response
            .headers_mut()
            .insert(reflection_name, HeaderValue::from_static(reflected_key));
    }
    response.headers_mut().insert(
        "x-provider-request-id",
        HeaderValue::from_static("safe-response-header-control"),
    );
    response.headers_mut().insert(
        header::CONNECTION,
        HeaderValue::from_static("x-private-hop"),
    );
    response.headers_mut().insert(
        "x-private-hop",
        HeaderValue::from_static("connection-scoped-canary"),
    );
    response.headers_mut().insert(
        header::TRAILER,
        HeaderValue::from_static("x-provider-trailer"),
    );
    response
}

fn sse_response(body: axum::body::Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(body)
        .expect("construct fixture SSE response")
}

fn openai_completed_stream() -> Response {
    sse_response(axum::body::Body::from(Bytes::from_static(
        b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_reserved_stream\",\"object\":\"response\",\"status\":\"in_progress\",\"model\":\"gpt-5.4\",\"usage\":null}}\n\nevent: response.in_progress\ndata: {\"type\":\"response.in_progress\",\"response\":{\"id\":\"resp_reserved_stream\",\"object\":\"response\",\"status\":\"in_progress\",\"model\":\"gpt-5.4\",\"usage\":null}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_reserved_stream\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"gpt-5.4\",\"usage\":{\"input_tokens\":9,\"input_tokens_details\":{\"cached_tokens\":4},\"output_tokens\":6}}}\n\n",
    )))
}

fn openai_extreme_usage_stream() -> Response {
    let payload = json!({
        "type": "response.completed",
        "response": {
            "id": "resp_reserved_extreme",
            "object": "response",
            "status": "completed",
            "model": "gpt-5.4",
            "usage": {
                "input_tokens": 1,
                "output_tokens": EXTREME_OUTPUT_TOKENS
            }
        }
    });
    sse_response(axum::body::Body::from(format!(
        "event: response.completed\ndata: {payload}\n\n"
    )))
}

fn openai_usage_then_empty_completed_stream() -> Response {
    sse_response(axum::body::Body::from(Bytes::from_static(
        b"event: response.output_text.done\ndata: {\"type\":\"response.output_text.done\",\"usage\":{\"input_tokens\":9,\"output_tokens\":6}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_reserved_empty_terminal\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"gpt-5.4\"}}\n\n",
    )))
}

fn anthropic_completed_stream() -> Response {
    sse_response(axum::body::Body::from(Bytes::from_static(
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_reserved_stream\",\"model\":\"claude-sonnet-5\",\"usage\":{\"input_tokens\":2,\"cache_read_input_tokens\":3,\"cache_creation_input_tokens\":4}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    )))
}

fn anthropic_done_stream() -> Response {
    sse_response(axum::body::Body::from(Bytes::from_static(
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_reserved_done\",\"model\":\"claude-sonnet-5\",\"usage\":{\"input_tokens\":2}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\ndata: [DONE]\n\n",
    )))
}

fn anthropic_foreign_completed_stream() -> Response {
    sse_response(axum::body::Body::from(Bytes::from_static(
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_reserved_foreign\",\"model\":\"claude-sonnet-5\",\"usage\":{\"input_tokens\":2}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.4\",\"usage\":{\"input_tokens\":99,\"output_tokens\":99}}}\n\n",
    )))
}

fn openai_error_stream() -> Response {
    let first = stream::once(async {
        Ok::<_, std::io::Error>(Bytes::from_static(
            b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n",
        ))
    });
    let reset_after_header_edge = stream::once(async {
        // `stream::iter([Ok, Err])` can yield both frames in one Hyper poll,
        // aborting before response headers are committed and exercising the
        // pre-header transport-error arm instead. Hold this error across one
        // pending poll so the client observes a real 200 stream before reset.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        Err::<Bytes, _>(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "fixture upstream stream reset",
        ))
    });
    sse_response(axum::body::Body::from_stream(
        first.chain(reset_after_header_edge),
    ))
}

fn openai_pending_stream() -> Response {
    let first = stream::once(async {
        Ok::<_, std::io::Error>(Bytes::from_static(
            b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n",
        ))
    });
    let never = stream::pending::<Result<Bytes, std::io::Error>>();
    sse_response(axum::body::Body::from_stream(first.chain(never)))
}

fn openai_trickling_rate_limit() -> Response {
    let frames = stream::unfold(true, |first| async move {
        if !first {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let bytes = if first {
            Bytes::from_static(
                br#"{"type":"response.completed","response":{"object":"response","status":"completed","model":"gpt-5.4","usage":{"input_tokens":7,"output_tokens":11}}}"#,
            )
        } else {
            Bytes::from_static(b" ")
        };
        Some((Ok::<_, std::io::Error>(bytes), false))
    });
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::RETRY_AFTER, "4")
        .body(axum::body::Body::from_stream(frames))
        .expect("construct trickling rate-limit response")
}

async fn reserved_upstream(State(captures): State<Captures>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("read captured provider body");
    let path = parts.uri.path().to_owned();
    captures.push(CapturedRequest {
        method: parts.method,
        path: path.clone(),
        headers: parts.headers,
        body: body.clone(),
    });
    let parsed = serde_json::from_slice::<Value>(&body).expect("provider received JSON");
    if parsed.get("input").and_then(Value::as_str) == Some("cancel") {
        captures.cancellation_seen.notify_one();
        captures.cancellation_release.notified().await;
    }

    match path.as_str() {
        "/v1/messages" => match parsed
            .pointer("/messages/0/content")
            .and_then(Value::as_str)
        {
            Some("anthropic-stream-final") => anthropic_completed_stream(),
            Some("anthropic-foreign-done") => anthropic_done_stream(),
            Some("anthropic-foreign-completed") => anthropic_foreign_completed_stream(),
            Some("fixture-success-body-reflection") => provider_success(
                json!({
                    "id": "msg_reserved_body_reflection",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-5",
                    "content": [{"type": "text", "text": ANTHROPIC_KEY}],
                    "usage": {"input_tokens": 2, "output_tokens": 5}
                }),
                ANTHROPIC_KEY,
            ),
            Some("anthropic-nonstream-foreign") => provider_success(
                json!({
                    "type": "response.completed",
                    "model": "claude-sonnet-5",
                    "usage": {
                        "input_tokens": 2,
                        "cache_read_input_tokens": 3,
                        "cache_creation_input_tokens": 4,
                        "output_tokens": 5
                    }
                }),
                ANTHROPIC_KEY,
            ),
            _ => provider_success(
                json!({
                    "id": "msg_reserved_fixture",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-5",
                    "content": [{"type": "text", "text": "reserved"}],
                    "usage": {
                        "input_tokens": 2,
                        "cache_read_input_tokens": 3,
                        "cache_creation_input_tokens": 4,
                        "output_tokens": 5
                    }
                }),
                ANTHROPIC_KEY,
            ),
        },
        "/v1/responses" => match parsed.get("input").and_then(Value::as_str) {
            Some("fixture-success-body-reflection") => provider_success(
                json!({
                    "id": "resp_reserved_body_reflection",
                    "object": "response",
                    "status": "completed",
                    "model": "gpt-5.4",
                    "output": [{
                        "type": "message",
                        "content": [{"type": "output_text", "text": OPENAI_KEY}]
                    }],
                    "usage": {"input_tokens": 7, "output_tokens": 11}
                }),
                OPENAI_KEY,
            ),
            Some("stream-final") => openai_completed_stream(),
            Some("stream-extreme-usage") => openai_extreme_usage_stream(),
            Some("stream-empty-terminal") => openai_usage_then_empty_completed_stream(),
            Some("stream-error") => openai_error_stream(),
            Some("stream-drop") => openai_pending_stream(),
            Some("rate-limit-trickle") => openai_trickling_rate_limit(),
            Some("rate-limit") => {
                let mut response = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "type": "response.completed",
                        "response": {
                            "object": "response",
                            "status": "completed",
                            "model": "gpt-5.4",
                            "usage": {"input_tokens": 7, "output_tokens": 11}
                        },
                        "error": {
                            "message": PROVIDER_REJECTION_SECRET,
                            "upstream_key": OPENAI_KEY
                        }
                    })),
                )
                    .into_response();
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("3"));
                response
            }
            Some("malformed") => provider_success(
                json!({
                    "id": "resp_reserved_malformed",
                    "object": "response",
                    "status": "completed",
                    "model": "gpt-5.4",
                    "output": [],
                    "usage": {
                        "input_tokens": "not-an-integer",
                        "output_tokens": 1
                    }
                }),
                OPENAI_KEY,
            ),
            Some("timeout") => {
                tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
                provider_success(
                    json!({
                        "id": "resp_reserved_too_late",
                        "object": "response",
                        "status": "completed",
                        "model": "gpt-5.4",
                        "output": [],
                        "usage": {"input_tokens": 1, "output_tokens": 1}
                    }),
                    OPENAI_KEY,
                )
            }
            Some("ordinary-incomplete") => provider_success(
                json!({
                    "id": "resp_reserved_incomplete",
                    "object": "response",
                    "status": "incomplete",
                    "model": "gpt-5.4",
                    "output": [],
                    "usage": {"input_tokens": 4, "output_tokens": 2}
                }),
                OPENAI_KEY,
            ),
            Some("provisional") => provider_success(
                json!({
                    "id": "resp_reserved_provisional",
                    "object": "response",
                    "status": "in_progress",
                    "model": "gpt-5.4",
                    "output": []
                }),
                OPENAI_KEY,
            ),
            Some("reject") => (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "message": PROVIDER_REJECTION_SECRET,
                        "upstream_key": OPENAI_KEY
                    }
                })),
            )
                .into_response(),
            _ => provider_success(
                json!({
                    "id": "resp_reserved_final",
                    "object": "response",
                    "status": "completed",
                    "model": "gpt-5.4",
                    "output": [],
                    "usage": {
                        "input_tokens": 7,
                        "input_tokens_details": {"cached_tokens": 2},
                        "output_tokens": 11
                    }
                }),
                OPENAI_KEY,
            ),
        },
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn legacy_upstream(State(captures): State<Captures>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("read legacy fallback body");
    captures.push(CapturedRequest {
        method: parts.method,
        path: parts.uri.path().to_owned(),
        headers: parts.headers,
        body,
    });
    Json(json!({
        "id": "legacy_fallback_was_called",
        "model": "claude-sonnet-5",
        "usage": {"input_tokens": 1, "output_tokens": 1}
    }))
    .into_response()
}

fn pool_policy(provider: ReservedProvider) -> ReservedPoolPolicy {
    ReservedPoolPolicy {
        provider,
        enabled: true,
        generation: 11,
        daily_authorized_micros: 50_000_000,
        concurrency_slots: 4,
        starts_per_epoch: 16,
        max_output_tokens: 64,
        // Include one configured lookalike per provider. Configuration is not
        // a pricing oracle: the live dispatch detector below proves an exact
        // allowed-model entry still cannot inherit a family price.
        allowed_models: match provider {
            ReservedProvider::Anthropic => BTreeSet::from([
                "claude-sonnet-5".to_owned(),
                "claude-sonnet-future-premium".to_owned(),
            ]),
            ReservedProvider::OpenAi => {
                BTreeSet::from(["gpt-5.4".to_owned(), "gpt-5.4-premium-unknown".to_owned()])
            }
        },
    }
}

fn policy() -> ReservedCapacityPolicy {
    ReservedCapacityPolicy {
        enabled: true,
        booking_epoch_secs: EPOCH_SECS,
        max_future_epochs: 24,
        projection: ProjectionLimits {
            booking_table_limit: 8,
            event_limit: 8,
            burn_bucket_secs: 300,
            burn_bucket_limit: 8,
        },
        anthropic: pool_policy(ReservedProvider::Anthropic),
        openai: pool_policy(ReservedProvider::OpenAi),
    }
}

fn resolved_pool(pool: &ReservedPoolPolicy) -> ReservedCapacityPoolConfig {
    ReservedCapacityPoolConfig {
        enabled: pool.enabled,
        generation: pool.generation,
        daily_authorized_micros: pool.daily_authorized_micros,
        concurrency_slots: pool.concurrency_slots,
        starts_per_epoch: pool.starts_per_epoch,
        max_output_tokens: pool.max_output_tokens,
        allowed_models: pool.allowed_models.clone(),
    }
}

fn resolved_config(policy: &ReservedCapacityPolicy) -> ReservedCapacityConfig {
    ReservedCapacityConfig {
        enabled: policy.enabled,
        booking_epoch_secs: policy.booking_epoch_secs,
        max_future_epochs: policy.max_future_epochs,
        booking_table_limit: policy.projection.booking_table_limit as u64,
        event_limit: policy.projection.event_limit as u64,
        burn_bucket_secs: policy.projection.burn_bucket_secs,
        burn_bucket_limit: policy.projection.burn_bucket_limit as u64,
        anthropic: resolved_pool(&policy.anthropic),
        openai: resolved_pool(&policy.openai),
    }
}

fn credentials() -> ReservedCredentials {
    ReservedCredentials::from_lookup(b"reserved-proxy-fingerprint-key", |name| match name {
        "ANTHROPIC_API_KEY2" => Some(OsString::from(ANTHROPIC_KEY)),
        "OPENAI_API_KEY" => Some(OsString::from(OPENAI_KEY)),
        _ => None,
    })
    .expect("construct reserved proxy credentials")
}

fn credentials_without_anthropic() -> ReservedCredentials {
    ReservedCredentials::from_lookup(b"reserved-proxy-fingerprint-key", |name| match name {
        "OPENAI_API_KEY" => Some(OsString::from(OPENAI_KEY)),
        _ => None,
    })
    .expect("construct degraded reserved proxy credentials")
}

fn legacy_account(upstream_url: String) -> AccountConfig {
    AccountConfig {
        name: "legacy-fallback".to_owned(),
        plan_type: "max".to_owned(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "legacy-fallback-access-fixture".to_owned(),
            refresh_token: "legacy-fallback-refresh-fixture".to_owned(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream_url),
        model: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

fn legacy_codex_account(upstream_url: String) -> AccountConfig {
    let mut account = legacy_account(upstream_url);
    account.name = "legacy-codex-fallback".to_owned();
    account.provider = Provider::OpenAI;
    account
}

fn kimi_account(upstream_url: String) -> AccountConfig {
    let mut account = legacy_account(upstream_url);
    account.name = "kimi/reserved-refusal".to_owned();
    account.provider = Provider::Kimi;
    account.credential = Some(Credential::KimiApiKey {
        key: "kimi-reserved-refusal-key".to_owned(),
        device_id: "kimi-reserved-refusal-device".to_owned(),
    });
    account.model = Some("k2p5".to_owned());
    account
}

fn proxy_config(legacy_url: String, policy: &ReservedCapacityPolicy) -> Config {
    let pools = throttle::config::PoolsConfig {
        reserved_capacity: resolved_config(policy),
        ..Default::default()
    };
    Config {
        schema_version: 5,
        server: ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            log_level: "error".to_owned(),
            upstream_url: legacy_url.clone(),
            remote_key: Some(CONTROL_KEY.to_owned()),
            rate_limit_rpm: 1,
            health_check_enabled: false,
            ..ServerConfig::default()
        },
        accounts: vec![
            legacy_account(legacy_url.clone()),
            legacy_codex_account(legacy_url),
        ],
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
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

fn current_epoch_start(now_ms: u64) -> String {
    let epoch_ms = EPOCH_SECS * 1_000;
    unix_ms_to_rfc3339(now_ms / epoch_ms * epoch_ms)
}

fn booking_body(
    provider: ReservedProvider,
    model: &str,
    epoch_start: &str,
    hold_micros: u64,
) -> Vec<u8> {
    booking_body_with_starts(provider, model, epoch_start, hold_micros, 8)
}

fn booking_body_with_starts(
    provider: ReservedProvider,
    model: &str,
    epoch_start: &str,
    hold_micros: u64,
    starts: u64,
) -> Vec<u8> {
    serde_json::to_vec(&CreateBookingRequest {
        schema: BOOKING_SCHEMA_V1.to_owned(),
        provider,
        model: model.to_owned(),
        epoch_start: epoch_start.to_owned(),
        hold_micros,
        concurrency_slots: 2,
        starts,
    })
    .expect("serialize booking body")
}

fn digest(body: &[u8]) -> String {
    RequestDigest::from_exact_body(body).canonical_header()
}

async fn create_booking(
    client: &Client,
    proxy_url: &str,
    idempotency_key: &str,
    body: &[u8],
) -> BookingResource {
    let response = client
        .post(format!("{proxy_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", idempotency_key)
        .header("content-digest", digest(body))
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .expect("create capacity booking");
    assert_eq!(response.status(), StatusCode::CREATED);
    response.json().await.expect("decode booking resource")
}

async fn post_reserved(
    client: &Client,
    proxy_url: &str,
    route: &str,
    booking_id: &str,
    idempotency_key: &str,
    body: &[u8],
) -> reqwest::Response {
    client
        .post(format!("{proxy_url}{route}"))
        .header("x-api-key", CONTROL_KEY)
        .header("authorization", format!("Bearer {CALLER_BEARER}"))
        .header("openai-project", "caller-project-must-not-reach-upstream")
        .header("x-client-request-id", "preserved-request-metadata")
        .header("x-codex-fixture", "unknown-control-must-not-reach-upstream")
        .header("x-throttle-capacity-booking", booking_id)
        .header("idempotency-key", idempotency_key)
        .header("content-digest", digest(body))
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .expect("dispatch reserved request")
}

async fn response_bytes(response: reqwest::Response) -> (StatusCode, Vec<u8>, Vec<u8>) {
    let status = response.status();
    let headers = serialized_headers(response.headers());
    let body = response
        .bytes()
        .await
        .expect("read reserved fixture response body")
        .to_vec();
    (status, headers, body)
}

async fn positive_openai_attempt_control(
    client: &Client,
    proxy_url: &str,
    captures: &Captures,
    booking_key: &str,
    dispatch_key: &str,
    input: &str,
) -> BookingResource {
    let booking_body = booking_body(
        ReservedProvider::OpenAi,
        "gpt-5.4",
        &current_epoch_start(now_ms_pub()),
        5_000_000,
    );
    let booking = create_booking(client, proxy_url, booking_key, &booking_body).await;
    let request_body = serde_json::to_vec(&json!({"model": "gpt-5.4", "input": input})).unwrap();
    let attempts_before = captures.len();
    let response = post_reserved(
        client,
        proxy_url,
        "/backend-api/codex/responses",
        &booking.booking_id,
        dispatch_key,
        &request_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .bytes()
        .await
        .expect("consume positive-control provider response");
    assert_eq!(
        captures.len(),
        attempts_before + 1,
        "positive control did not advance the real provider-attempt counter"
    );
    booking
}

async fn assert_refusal_without_provider_attempt(
    response: reqwest::Response,
    expected_status: StatusCode,
    expected_code: ErrorCode,
    captures: &Captures,
    attempts_before: usize,
) {
    assert_eq!(response.status(), expected_status);
    let body = response
        .json::<Value>()
        .await
        .expect("decode fail-closed reserved response");
    assert_eq!(body["code"], expected_code.as_str());
    assert_eq!(
        captures.len(),
        attempts_before,
        "a fail-closed reserved case reached the provider socket"
    );
}

async fn wait_for_one_terminal(
    service: &ReservedCapacityService,
    booking_id: &str,
    before: &BookingResource,
) -> BookingResource {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
    loop {
        let booking = service
            .get_booking(booking_id, now_ms_pub())
            .expect("read booking while awaiting terminal settlement");
        if booking.active_dispatches == 0
            && booking.starts_consumed == before.starts_consumed + 1
            && (booking.committed_final_micros > before.committed_final_micros
                || booking.provisional_consumed_micros > before.provisional_consumed_micros)
        {
            return booking;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "reserved dispatch did not reach one durable terminal before the deadline"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn replay_dispatch(
    client: &Client,
    proxy_url: &str,
    route: &str,
    booking_id: &str,
    idempotency_key: &str,
    body: &[u8],
) -> DispatchResource {
    let response = post_reserved(client, proxy_url, route, booking_id, idempotency_key, body).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let payload: Value = response.json().await.expect("decode duplicate dispatch");
    assert_eq!(payload["code"], "duplicate_dispatch");
    serde_json::from_value(payload["dispatch"].clone()).expect("decode replay dispatch receipt")
}

fn assert_provisional_transition(
    before: &BookingResource,
    after: &BookingResource,
    dispatch: &DispatchResource,
    terminal_kind: &str,
    usage_completeness: &str,
) {
    assert_eq!(dispatch.state, DispatchState::Provisional);
    assert_eq!(dispatch.terminal_kind.as_deref(), Some(terminal_kind));
    assert_eq!(
        dispatch.usage_completeness.as_deref(),
        Some(usage_completeness)
    );
    assert_eq!(dispatch.provisional_micros, dispatch.held_micros);
    assert_eq!(dispatch.final_micros, 0);
    assert_eq!(after.active_dispatches, 0);
    assert_eq!(after.active_dispatch_holds_micros, 0);
    assert_eq!(after.starts_consumed, before.starts_consumed + 1);
    assert_eq!(
        after.provisional_consumed_micros - before.provisional_consumed_micros,
        dispatch.held_micros
    );
    assert_eq!(
        before.remaining_micros - after.remaining_micros,
        dispatch.held_micros
    );
    assert_eq!(after.committed_final_micros, before.committed_final_micros);
    assert_eq!(after.released_micros, before.released_micros);
}

// The live-path refusal oracle keeps every request dimension explicit so a
// test case cannot accidentally borrow defaults from the production helper.
#[allow(clippy::too_many_arguments)]
async fn assert_reserved_body_refused(
    client: &Client,
    proxy_url: &str,
    service: &ReservedCapacityService,
    reserved_captures: &Captures,
    legacy_captures: &Captures,
    route: &str,
    booking_id: &str,
    idempotency_key: &str,
    body: Vec<u8>,
) {
    let before = service
        .get_booking(booking_id, now_ms_pub())
        .expect("read booking before priced-control refusal");
    let reserved_attempts_before = reserved_captures.len();
    let legacy_attempts_before = legacy_captures.len();
    let response =
        post_reserved(client, proxy_url, route, booking_id, idempotency_key, &body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        ErrorCode::InvalidRequest.as_str()
    );
    assert_eq!(
        reserved_captures.len(),
        reserved_attempts_before,
        "unsupported pricing/provider expansion reached the reserved upstream socket"
    );
    assert_eq!(
        legacy_captures.len(),
        legacy_attempts_before,
        "booking-bound pricing refusal fell through to a legacy upstream socket"
    );
    let mut after = service
        .get_booking(booking_id, now_ms_pub())
        .expect("read booking after priced-control refusal");
    // These are response-envelope fields generated afresh by each GET, not
    // booking authority. Equalize only them so every durable counter, state,
    // condition, timestamp, and resource version must remain byte-for-byte
    // equivalent across the real combined-router refusal.
    after.server_utc.clone_from(&before.server_utc);
    after.request_id.clone_from(&before.request_id);
    assert_eq!(
        after, before,
        "pre-acquisition refusal changed booking authority"
    );
}

fn header<'a>(request: &'a CapturedRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
}

fn assert_provider_credential_headers_sanitized(response: &reqwest::Response) {
    assert_eq!(
        response
            .headers()
            .get("x-provider-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("safe-response-header-control"),
        "safe upstream response-header control was not relayed"
    );
    for name in [
        "authorization",
        "authentication",
        "x-authentication",
        "x-api-key",
        "api-key",
        "anthropic-api-key",
        "openai-api-key",
        "x-anthropic-api-key",
        "x-openai-api-key",
        "x-api-token",
        "x-auth-token",
        "x-access-token",
        "x-client-secret",
        "x-secret-key",
        "subscription-key",
        "auth-token",
        "access-token",
        "x-apikey",
        "vendor-authtoken",
        "x-accesstoken",
        "x-authorization",
        "x-private-hop",
        "trailer",
    ] {
        assert!(
            response.headers().get(name).is_none(),
            "provider credential response header {name} reached the client"
        );
    }
    for provider_key in fixture_secret_bytes() {
        assert!(
            response.headers().values().all(|value| !value
                .as_bytes()
                .windows(provider_key.len())
                .any(|window| window == provider_key)),
            "a relayed response header contained reserved provider credential bytes"
        );
    }
}

#[test]
fn provider_response_detector_plants_opposite_key_selected_only_sabotage() {
    let response = provider_success(
        json!({"fixture": "response-header-sabotage"}),
        ANTHROPIC_KEY,
    );
    let headers = serialized_headers(response.headers());
    for fixture_index in 0..fixture_secret_bytes().len() {
        assert!(
            contains_fixture_secret(&headers, fixture_index),
            "hostile provider fixture did not plant fixed-key ordinal {fixture_index}"
        );
    }
    assert!(
        headers
            .windows(OPENAI_KEY.len())
            .any(|window| window == OPENAI_KEY.as_bytes()),
        "selected-only filtering sabotage premise did not expose the opposite key"
    );
}

#[test]
fn fixture_secret_scanner_detects_each_planted_isolated_artifact_without_echoing_values() {
    let scratch = ScratchDir::new("reserved-secret-scanner-sabotage");
    let mut artifacts = Vec::new();
    for (fixture_index, secret) in fixture_secret_bytes().into_iter().enumerate() {
        let path = scratch.path().join(format!("planted-{fixture_index}.bin"));
        let mut planted = b"isolated-prefix\0".to_vec();
        planted.extend_from_slice(secret);
        planted.extend_from_slice(b"\0isolated-suffix");
        std::fs::write(&path, planted).expect("write isolated secret-scanner sabotage");
        artifacts.push((
            format!("planted fixture artifact {fixture_index}"),
            std::fs::read(path).expect("read isolated secret-scanner sabotage"),
        ));
    }

    let hits = fixture_secret_hits(&artifacts);
    assert_eq!(
        hits,
        vec![
            ("planted fixture artifact 0".to_owned(), 0),
            ("planted fixture artifact 1".to_owned(), 1),
        ],
        "the scanner must identify both planted fixtures by ordinal without reporting their bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_reserved_path_keeps_fixture_secrets_out_of_every_untrusted_artifact() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let trace_bytes = captured_traces();
    trace_bytes.lock().unwrap().clear();
    tracing::error!(
        target: "reserved_capacity_fixture_canary",
        "reserved trace capture positive control"
    );

    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/messages", post(reserved_upstream))
            .route("/v1/responses", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let _upstream = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &reserved_server.url()),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &reserved_server.url()),
    ]);

    let scratch = ScratchDir::new("reserved-secret-canary-live-path");
    let now = now_ms_pub();
    let policy = policy();
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        "local-install:reserved-secret-canary".to_owned(),
        now,
    )
    .expect("open reserved secret-canary authority");
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(service.clone())),
    )
    .expect("construct reserved secret-canary proxy");
    let proxy_server = TestServer::start(app).await;
    let proxy_url = proxy_server.url();
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let mut artifacts = Vec::<SecretArtifact>::new();

    let capabilities = client
        .get(format!("{proxy_url}/v1/reserved-capacity/capabilities"))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("read reserved capabilities");
    let (status, headers, body) = response_bytes(capabilities).await;
    assert_eq!(status, StatusCode::OK);
    artifacts.push(("capabilities api headers".to_owned(), headers));
    artifacts.push(("capabilities api body".to_owned(), body));

    let epoch_start = current_epoch_start(now);
    let anthropic_booking_body = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &epoch_start,
        5_000_000,
    );
    let anthropic_booking_response = client
        .post(format!("{proxy_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "secret-canary-anthropic-booking-0001")
        .header("content-digest", digest(&anthropic_booking_body))
        .header("content-type", "application/json")
        .body(anthropic_booking_body)
        .send()
        .await
        .expect("create Anthropic secret-canary booking");
    let (status, headers, body) = response_bytes(anthropic_booking_response).await;
    assert_eq!(status, StatusCode::CREATED);
    artifacts.push(("anthropic booking api headers".to_owned(), headers));
    artifacts.push(("anthropic booking api body".to_owned(), body.clone()));
    let anthropic_booking: BookingResource =
        serde_json::from_slice(&body).expect("decode Anthropic secret-canary booking");

    let openai_booking_body =
        booking_body(ReservedProvider::OpenAi, "gpt-5.4", &epoch_start, 5_000_000);
    let openai_booking_response = client
        .post(format!("{proxy_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "secret-canary-openai-booking-0001")
        .header("content-digest", digest(&openai_booking_body))
        .header("content-type", "application/json")
        .body(openai_booking_body)
        .send()
        .await
        .expect("create OpenAI secret-canary booking");
    let (status, headers, body) = response_bytes(openai_booking_response).await;
    assert_eq!(status, StatusCode::CREATED);
    artifacts.push(("openai booking api headers".to_owned(), headers));
    artifacts.push(("openai booking api body".to_owned(), body.clone()));
    let openai_booking: BookingResource =
        serde_json::from_slice(&body).expect("decode OpenAI secret-canary booking");

    let anthropic_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "fixture-success-body-reflection"}]
    }))
    .unwrap();
    let anthropic_response = post_reserved(
        &client,
        &proxy_url,
        "/v1/messages",
        &anthropic_booking.booking_id,
        "secret-canary-anthropic-dispatch-0001",
        &anthropic_body,
    )
    .await;
    let (status, headers, trusted_anthropic_success_body) =
        response_bytes(anthropic_response).await;
    assert_eq!(status, StatusCode::OK);
    artifacts.push(("anthropic success api headers".to_owned(), headers));
    assert!(
        contains_fixture_secret(&trusted_anthropic_success_body, 0)
            && !contains_fixture_secret(&trusted_anthropic_success_body, 1),
        "the trusted Anthropic provider-body control did not reflect only its own fixture"
    );

    let openai_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4",
        "input": "fixture-success-body-reflection"
    }))
    .unwrap();
    let openai_response = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &openai_booking.booking_id,
        "secret-canary-openai-dispatch-0001",
        &openai_body,
    )
    .await;
    let (status, headers, trusted_openai_success_body) = response_bytes(openai_response).await;
    assert_eq!(status, StatusCode::OK);
    artifacts.push(("openai success api headers".to_owned(), headers));
    assert!(
        contains_fixture_secret(&trusted_openai_success_body, 1)
            && !contains_fixture_secret(&trusted_openai_success_body, 0),
        "the trusted OpenAI provider-body control did not reflect only its own fixture"
    );

    // Successful provider bodies are intentionally byte-transparent. They are
    // the documented trusted-output exception and are therefore proven above,
    // but never included in the clean-artifact claim below. Headers, errors,
    // durable state, control resources, and observer DTOs have no such exception.
    let attempts = reserved_captures.all();
    assert_eq!(attempts.len(), 2);
    let anthropic_attempt = attempts
        .iter()
        .find(|attempt| attempt.path == "/v1/messages")
        .expect("capture Anthropic secret-canary attempt");
    assert!(
        header(anthropic_attempt, "authorization")
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            .is_some_and(|value| value == ANTHROPIC_KEY.as_bytes()),
        "the real Anthropic provider boundary did not receive fixture credential 0"
    );
    let openai_attempt = attempts
        .iter()
        .find(|attempt| attempt.path == "/v1/responses")
        .expect("capture OpenAI secret-canary attempt");
    assert!(
        header(openai_attempt, "authorization")
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            .is_some_and(|value| value == OPENAI_KEY.as_bytes()),
        "the real OpenAI provider boundary did not receive fixture credential 1"
    );

    let reject_body = serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "reject"})).unwrap();
    let rejection = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &openai_booking.booking_id,
        "secret-canary-openai-rejection-0002",
        &reject_body,
    )
    .await;
    let (status, headers, body) = response_bytes(rejection).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    artifacts.push(("provider refusal api headers".to_owned(), headers));
    artifacts.push(("provider refusal api body".to_owned(), body));

    let typed_error = service
        .get_booking("secret-canary-missing-booking", now_ms_pub())
        .expect_err("missing booking must produce one typed error");
    artifacts.push((
        "typed error json".to_owned(),
        serde_json::to_vec(&typed_error).expect("serialize typed reserved error"),
    ));
    artifacts.push((
        "typed error debug".to_owned(),
        format!("{typed_error:?}").into_bytes(),
    ));
    artifacts.push((
        "credential debug".to_owned(),
        format!("{:?}", credentials()).into_bytes(),
    ));

    let snapshot_response = client
        .get(format!("{proxy_url}/v1/reserved-capacity/snapshot"))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("read reserved secret-canary snapshot");
    let (status, headers, body) = response_bytes(snapshot_response).await;
    assert_eq!(status, StatusCode::OK);
    artifacts.push(("snapshot api headers".to_owned(), headers));
    artifacts.push(("snapshot api body".to_owned(), body));

    let (monitor_tx, mut monitor_rx) = tokio::sync::mpsc::unbounded_channel();
    let monitor = spawn_poller(proxy_url.clone(), Some(CONTROL_KEY.to_owned()), monitor_tx);
    let monitor_snapshot = tokio::time::timeout(std::time::Duration::from_secs(6), async {
        loop {
            match monitor_rx.recv().await {
                Some(Fetched::ReservedSnapshot(snapshot)) => break snapshot,
                Some(_) => {}
                None => panic!("monitor poller stopped before the reserved secret-canary DTO"),
            }
        }
    })
    .await
    .expect("monitor poller did not publish the reserved secret-canary DTO");
    monitor.abort();
    artifacts.push((
        "monitor reserved dto serialization".to_owned(),
        serde_json::to_vec(monitor_snapshot.as_ref())
            .expect("serialize monitor-facing reserved DTO"),
    ));

    let database = service
        .database_path()
        .expect("secret-canary authority has a dedicated database");
    artifacts.extend(sqlite_artifacts(&database));
    let traces = trace_bytes.lock().unwrap().clone();
    assert!(
        traces
            .windows(b"reserved trace capture positive control".len())
            .any(|window| window == b"reserved trace capture positive control"),
        "trace capture was empty or disconnected, making its scan vacuous"
    );
    artifacts.push(("captured tracing and log output".to_owned(), traces));

    let hits = fixture_secret_hits(&artifacts);
    assert!(
        hits.is_empty(),
        "reserved fixture secret scanner reported artifact labels and ordinals: {hits:?}"
    );
    assert_eq!(legacy_captures.len(), 0);
    assert!(service.conservation_audit().unwrap().ok);

    proxy_server.stop().await;
    reserved_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_busy_corruption_and_same_generation_mismatch_refuse_before_provider_send() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/responses", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let _upstream = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &reserved_server.url()),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &reserved_server.url()),
    ]);
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    // BUSY: prove the socket/counter with one real success, then hold SQLite's
    // writer reservation from an independent connection. WAL readers remain
    // available, so the request reaches the real claim transaction and must
    // fail there before the already-prepared request can be consumed.
    let busy_scratch = ScratchDir::new("reserved-busy-refusal");
    let busy_policy = policy();
    let busy_service = ReservedCapacityService::open_with_credentials(
        busy_scratch.path(),
        busy_policy.clone(),
        credentials(),
        "local-install:reserved-busy-refusal".to_owned(),
        now_ms_pub(),
    )
    .expect("open busy-refusal authority");
    let (busy_app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &busy_policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(busy_service.clone())),
    )
    .expect("construct busy-refusal proxy");
    let busy_proxy = TestServer::start(busy_app).await;
    let busy_booking = positive_openai_attempt_control(
        &client,
        &busy_proxy.url(),
        &reserved_captures,
        "busy-positive-booking-0001",
        "busy-positive-dispatch-0001",
        "busy-positive-control",
    )
    .await;
    let busy_db = busy_service.database_path().unwrap();
    let busy_lock = rusqlite::Connection::open(&busy_db).expect("open independent busy writer");
    busy_lock
        .execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
        .expect("hold independent SQLite writer reservation");
    let busy_attempts = reserved_captures.len();
    let busy_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "busy-refusal"})).unwrap();
    let busy_response = post_reserved(
        &client,
        &busy_proxy.url(),
        "/backend-api/codex/responses",
        &busy_booking.booking_id,
        "busy-refused-dispatch-0002",
        &busy_body,
    )
    .await;
    assert_refusal_without_provider_attempt(
        busy_response,
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::StoreUnavailable,
        &reserved_captures,
        busy_attempts,
    )
    .await;
    busy_lock
        .execute_batch("ROLLBACK;")
        .expect("release independent SQLite writer reservation");
    assert_eq!(
        busy_service.capability_status(ReservedProvider::OpenAi),
        CapabilityStatus::StoreUnavailable,
        "the busy write failure did not latch the authority closed"
    );
    busy_proxy.stop().await;

    // CORRUPTION: delete the exact epoch authority row beneath a live booking.
    // This is a durable, positive sabotage (one affected row), and the
    // production pre-handoff authority check must report integrity failure.
    let corrupt_scratch = ScratchDir::new("reserved-corruption-refusal");
    let corrupt_policy = policy();
    let corrupt_service = ReservedCapacityService::open_with_credentials(
        corrupt_scratch.path(),
        corrupt_policy.clone(),
        credentials(),
        "local-install:reserved-corruption-refusal".to_owned(),
        now_ms_pub(),
    )
    .expect("open corruption-refusal authority");
    let (corrupt_app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &corrupt_policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(corrupt_service.clone())),
    )
    .expect("construct corruption-refusal proxy");
    let corrupt_proxy = TestServer::start(corrupt_app).await;
    let corrupt_booking = positive_openai_attempt_control(
        &client,
        &corrupt_proxy.url(),
        &reserved_captures,
        "corrupt-positive-booking-0001",
        "corrupt-positive-dispatch-0001",
        "corrupt-positive-control",
    )
    .await;
    let corrupt_db = corrupt_service.database_path().unwrap();
    let corruptor = rusqlite::Connection::open(corrupt_db).expect("open corruption saboteur");
    corruptor
        .execute_batch("PRAGMA foreign_keys=ON;")
        .expect("enable corruption-saboteur foreign keys");
    let deleted = corruptor
        .execute(
            "DELETE FROM reserved_pool_epochs
             WHERE pool_id=(SELECT pool_id FROM capacity_bookings WHERE booking_id=?1)
               AND epoch_start_ms=(
                   SELECT epoch_start_ms FROM capacity_bookings WHERE booking_id=?1
               )",
            rusqlite::params![corrupt_booking.booking_id],
        )
        .expect("plant missing durable epoch authority");
    assert_eq!(
        deleted, 1,
        "corruption sabotage did not remove one authority row"
    );
    let corrupt_attempts = reserved_captures.len();
    let corrupt_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "corrupt-refusal"})).unwrap();
    let corrupt_response = post_reserved(
        &client,
        &corrupt_proxy.url(),
        "/backend-api/codex/responses",
        &corrupt_booking.booking_id,
        "corrupt-refused-dispatch-0002",
        &corrupt_body,
    )
    .await;
    assert_refusal_without_provider_attempt(
        corrupt_response,
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::IntegrityViolation,
        &reserved_captures,
        corrupt_attempts,
    )
    .await;
    assert_eq!(
        corrupt_service.capability_status(ReservedProvider::OpenAi),
        CapabilityStatus::StoreUnavailable,
        "the integrity failure did not latch the authority closed"
    );
    corrupt_proxy.stop().await;

    // SAME GENERATION: establish a valid booking and provider attempt, close
    // the first owner, then reopen the same database with a changed policy but
    // no generation bump. The durable pool row must remain degraded and block
    // the old booking before a second provider handoff.
    let mismatch_scratch = ScratchDir::new("reserved-policy-mismatch-refusal");
    let original_policy = policy();
    let authority_id = "local-install:reserved-policy-mismatch-refusal";
    let original_service = ReservedCapacityService::open_with_credentials(
        mismatch_scratch.path(),
        original_policy.clone(),
        credentials(),
        authority_id.to_owned(),
        now_ms_pub(),
    )
    .expect("open original policy authority");
    let (original_app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &original_policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(original_service.clone())),
    )
    .expect("construct original policy proxy");
    let original_proxy = TestServer::start(original_app).await;
    let mismatch_booking = positive_openai_attempt_control(
        &client,
        &original_proxy.url(),
        &reserved_captures,
        "mismatch-positive-booking-0001",
        "mismatch-positive-dispatch-0001",
        "mismatch-positive-control",
    )
    .await;
    original_proxy.stop().await;
    drop(original_service);

    let mut mismatched_policy = original_policy;
    mismatched_policy.openai.max_output_tokens -= 1;
    let mismatched_service = ReservedCapacityService::open_with_credentials(
        mismatch_scratch.path(),
        mismatched_policy.clone(),
        credentials(),
        authority_id.to_owned(),
        now_ms_pub(),
    )
    .expect("reopen same-generation mismatched authority");
    assert_eq!(
        mismatched_service.capability_status(ReservedProvider::OpenAi),
        CapabilityStatus::PolicyMismatch,
        "same-generation policy sabotage did not make the pool non-ready"
    );
    let (mismatch_app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &mismatched_policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(mismatched_service.clone())),
    )
    .expect("construct same-generation mismatch proxy");
    let mismatch_proxy = TestServer::start(mismatch_app).await;
    let mismatch_attempts = reserved_captures.len();
    let mismatch_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "mismatch-refusal"})).unwrap();
    let mismatch_response = post_reserved(
        &client,
        &mismatch_proxy.url(),
        "/backend-api/codex/responses",
        &mismatch_booking.booking_id,
        "mismatch-refused-dispatch-0002",
        &mismatch_body,
    )
    .await;
    assert_refusal_without_provider_attempt(
        mismatch_response,
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::CredentialDegraded,
        &reserved_captures,
        mismatch_attempts,
    )
    .await;
    assert_eq!(
        mismatched_service.capability_status(ReservedProvider::OpenAi),
        CapabilityStatus::PolicyMismatch
    );
    mismatch_proxy.stop().await;

    assert_eq!(
        reserved_captures.len(),
        3,
        "only the three positive controls may reach the provider"
    );
    assert_eq!(
        legacy_captures.len(),
        0,
        "a fail-closed reserved case fell through to the legacy upstream"
    );
    reserved_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn combined_loopback_requires_control_auth_on_legacy_and_reserved_routes() {
    let scratch = ScratchDir::new("reserved-combined-loopback-auth");
    let policy = policy();
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        "local-install:reserved-loopback-auth-fixture".to_owned(),
        now_ms_pub(),
    )
    .expect("open reserved-capacity authority");
    let mut config = proxy_config("http://127.0.0.1:9".to_owned(), &policy);
    config.server.host = "127.0.0.1".to_owned();
    config.server.remote_key = None;
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        config,
        StateStore::new_empty(),
        None,
        Some(Arc::new(service)),
    )
    .expect("construct token-less loopback combined app");
    let server = TestServer::start(app).await;
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    // VIBE-3916 removed the combined app's token-less loopback exemption: a
    // legacy management route takes control auth too (before, it was served
    // without a credential on a loopback bind), and the managed token opens it.
    let legacy_status = client
        .get(format!("{}/status", server.url()))
        .send()
        .await
        .expect("call legacy loopback management route");
    assert_eq!(
        legacy_status.status(),
        StatusCode::UNAUTHORIZED,
        "a legacy management route without a credential is refused on a loopback bind"
    );
    let legacy_authenticated = client
        .get(format!("{}/status", server.url()))
        .header(
            "x-api-key",
            isolated_install_identity::managed_local_client_token("claude"),
        )
        .send()
        .await
        .expect("call legacy loopback management route with the managed token");
    assert_ne!(
        legacy_authenticated.status(),
        StatusCode::UNAUTHORIZED,
        "the managed token opens the legacy management route"
    );

    for (method, path) in [
        (Method::GET, "/v1/reserved-capacity/capabilities"),
        (Method::POST, "/v1/capacity-bookings"),
        (Method::GET, "/v1/capacity-bookings/not-a-booking"),
        (Method::POST, "/v1/capacity-bookings/not-a-booking:release"),
        (Method::GET, "/v1/reserved-capacity/snapshot"),
    ] {
        let response = client
            .request(method, format!("{}{}", server.url(), path))
            .send()
            .await
            .expect("call reserved control route without a bearer");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "combined loopback reserved route {path} inherited the legacy exemption"
        );
    }

    let managed_token = isolated_install_identity::managed_local_client_token("claude");
    let authenticated = client
        .get(format!(
            "{}/v1/reserved-capacity/capabilities",
            server.url()
        ))
        .bearer_auth(&managed_token)
        .send()
        .await
        .expect("call reserved control route with managed bearer");
    assert_eq!(authenticated.status(), StatusCode::OK);

    server.stop().await;

    let mut disabled_policy = policy.clone();
    disabled_policy.enabled = false;
    let mut disabled_config = proxy_config("http://127.0.0.1:9".to_owned(), &disabled_policy);
    disabled_config.server.host = "127.0.0.1".to_owned();
    disabled_config.server.remote_key = None;
    let (disabled_app, _, _) = create_app_with_state_and_reserved_capacity(
        disabled_config,
        StateStore::new_empty(),
        None,
        None,
    )
    .expect("construct disabled token-less loopback combined app");
    let disabled_server = TestServer::start(disabled_app).await;
    let response = client
        .get(format!(
            "{}/v1/reserved-capacity/capabilities",
            disabled_server.url()
        ))
        .bearer_auth(&managed_token)
        .send()
        .await
        .expect("call disabled reserved capabilities with managed bearer");
    assert_eq!(response.status(), StatusCode::OK);
    let capabilities = response
        .json::<CapabilitiesResponse>()
        .await
        .expect("decode disabled reserved capabilities");
    assert_eq!(
        capabilities.pools.len(),
        2,
        "the absent-service fallback must report both configured providers"
    );
    assert_eq!(
        capabilities
            .pools
            .iter()
            .map(|pool| pool.provider)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([ReservedProvider::Anthropic, ReservedProvider::OpenAi]),
        "the absent-service fallback returned duplicate or unexpected pools"
    );
    assert!(
        capabilities
            .pools
            .iter()
            .all(|pool| pool.status == CapabilityStatus::Disabled),
        "globally disabled reserved capacity must report both pools disabled"
    );
    assert!(
        capabilities
            .pools
            .iter()
            .all(|pool| pool.fulfillment == BEST_EFFORT_FULFILLMENT),
        "the absent-service fallback must state the exact best-effort non-guarantee"
    );

    disabled_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_kimi_booking_is_a_typed_refusal_without_any_upstream_or_health_mutation() {
    async fn plant_socket_control(
        client: &Client,
        url: &str,
        captures: &Captures,
        label: &str,
    ) -> usize {
        let before = captures.len();
        let response = client
            .post(format!("{url}/positive-control"))
            .body(format!("{label}-positive-control"))
            .send()
            .await
            .unwrap_or_else(|error| panic!("{label} positive control failed: {error}"));
        assert!(
            response.status().is_success(),
            "{label} positive control returned {}",
            response.status()
        );
        response
            .bytes()
            .await
            .unwrap_or_else(|error| panic!("{label} positive-control body failed: {error}"));
        let planted = captures.len();
        assert_eq!(
            planted,
            before + 1,
            "{label} socket detector did not observe its positive control"
        );
        planted
    }

    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let fixed_captures = Captures::default();
    let fixed_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(fixed_captures.clone()),
    )
    .await;
    let kimi_captures = Captures::default();
    let kimi_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(kimi_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let fixed_url = fixed_server.url();
    let _env = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &fixed_url),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &fixed_url),
    ]);

    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let fixed_attempts =
        plant_socket_control(&client, &fixed_url, &fixed_captures, "fixed-provider").await;
    let kimi_attempts =
        plant_socket_control(&client, &kimi_server.url(), &kimi_captures, "Kimi").await;
    let legacy_attempts =
        plant_socket_control(&client, &legacy_server.url(), &legacy_captures, "legacy").await;

    let policy = policy();
    let scratch = ScratchDir::new("reserved-kimi-route-refusal");
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        "local-install:reserved-kimi-route-refusal".to_owned(),
        now_ms_pub(),
    )
    .expect("open Kimi reserved-refusal authority");
    let mut config = proxy_config(legacy_server.url(), &policy);
    config.accounts = vec![kimi_account(kimi_server.url())];

    // Materialize every Kimi state surface that a legacy attempt may change.
    // The soft failure keeps the account routable while giving a successful
    // clean EOF something observable to clear.
    const KIMI_ACCOUNT: &str = "kimi/reserved-refusal";
    let state = StateStore::new_empty();
    state.set_cooldown(KIMI_ACCOUNT, 0);
    let sampled_now = now_ms_pub();
    assert_ne!(
        sampled_now,
        u64::MAX,
        "fixture requires a valid wall sample"
    );
    state.update_request_rate_limits(
        KIMI_ACCOUNT,
        RateLimitInfo {
            utilization_5h: Some(0.25),
            reset_5h: Some(sampled_now / 1_000 + 3_600),
            status_5h: Some("allowed".to_owned()),
            utilization_7d: Some(0.50),
            reset_7d: Some(sampled_now / 1_000 + 86_400),
            status_7d: Some("allowed".to_owned()),
            parallel_limit: Some(4),
            parallel_in_flight: Some(1),
            ..Default::default()
        },
    );
    state
        .record_account_failure_at(KIMI_ACCOUNT, "other", sampled_now)
        .expect("plant routable Kimi failure evidence");
    let health_before = state.plan_health(KIMI_ACCOUNT);
    assert_eq!(
        health_before,
        PlanHealth::Live,
        "positive Kimi usage evidence must make the baseline non-default"
    );
    let account_before = serde_json::to_value(
        state
            .account_states()
            .get(KIMI_ACCOUNT)
            .expect("materialized Kimi account state"),
    )
    .unwrap();
    let rate_before = serde_json::to_value(
        state
            .rate_limit_snapshot()
            .get(KIMI_ACCOUNT)
            .expect("materialized Kimi usage state"),
    )
    .unwrap();
    let failures_before = state.account_failure_snapshot();
    assert_eq!(
        failures_before[KIMI_ACCOUNT].class, "other",
        "the clean-EOF mutation detector was not planted"
    );

    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        config,
        state.clone(),
        None,
        Some(Arc::new(service)),
    )
    .expect("construct Kimi reserved-refusal proxy");
    let proxy = TestServer::start(app).await;
    let body = serde_json::to_vec(&json!({
        "model": "k2p5",
        "max_tokens": 8,
        "messages": [{"role": "user", "content": "reserved Kimi refusal"}]
    }))
    .unwrap();
    let response = client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("x-api-key", CONTROL_KEY)
        .header("x-throttle-capacity-booking", "kimi-route-refusal-booking")
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("send authenticated booking-bound Kimi request");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let refusal: Value = response.json().await.expect("decode typed Kimi refusal");
    assert_eq!(
        refusal["code"],
        ErrorCode::UnsupportedRoute.as_str(),
        "Kimi auth must reach reserved route validation, not a generic auth or legacy error"
    );

    assert_eq!(
        kimi_captures.len(),
        kimi_attempts,
        "booking-bound Kimi refusal reached the Kimi provider socket"
    );
    assert_eq!(
        fixed_captures.len(),
        fixed_attempts,
        "booking-bound Kimi refusal reached a fixed reserved-provider socket"
    );
    assert_eq!(
        legacy_captures.len(),
        legacy_attempts,
        "booking-bound Kimi refusal fell through to the generic legacy upstream"
    );
    assert_eq!(
        serde_json::to_value(
            state
                .account_states()
                .get(KIMI_ACCOUNT)
                .expect("Kimi account state survived refusal"),
        )
        .unwrap(),
        account_before,
        "typed reserved refusal mutated Kimi cooldown/admission state"
    );
    assert_eq!(
        serde_json::to_value(
            state
                .rate_limit_snapshot()
                .get(KIMI_ACCOUNT)
                .expect("Kimi usage state survived refusal"),
        )
        .unwrap(),
        rate_before,
        "typed reserved refusal mutated Kimi usage evidence"
    );
    assert_eq!(
        state.account_failure_snapshot(),
        failures_before,
        "typed reserved refusal cleared or appended PlanHealth failure evidence"
    );
    assert_eq!(
        state.plan_health(KIMI_ACCOUNT),
        health_before,
        "typed reserved refusal mutated the canonical Kimi PlanHealth verdict"
    );

    proxy.stop().await;
    fixed_server.stop().await;
    kimi_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_split_routers_share_one_reserved_authority() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/messages", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let reserved_url = reserved_server.url();
    let _env = EnvRestore::set(&[("THROTTLE_TEST_UPSTREAM", &reserved_url)]);

    let scratch = ScratchDir::new("reserved-production-split-routers");
    let now = now_ms_pub();
    let policy = policy();
    let service = Arc::new(
        ReservedCapacityService::open_with_credentials(
            scratch.path(),
            policy.clone(),
            credentials(),
            "local-install:reserved-production-split".to_owned(),
            now,
        )
        .expect("open shared reserved authority"),
    );
    let mut provider_config = proxy_config(legacy_server.url(), &policy);
    provider_config.accounts = vec![legacy_account(legacy_server.url())];
    let control_config = provider_config.clone();
    let runtime = Arc::new(Runtime::new());
    let (provider_app, _) = create_proxy_app_with_reserved_capacity(
        provider_config,
        StateStore::new_empty(),
        None,
        None,
        &runtime,
        Some(service.clone()),
    )
    .expect("construct production provider router");
    let control_app = create_control_app_with_reserved_capacity(
        control_config,
        StateStore::new_empty(),
        &runtime,
        Some(service.clone()),
    )
    .expect("construct production control router");
    let provider_proxy = TestServer::start(provider_app).await;
    let control_proxy = TestServer::start(control_app).await;
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    for (method, path) in [
        (Method::GET, "/v1/reserved-capacity/capabilities"),
        (Method::POST, "/v1/capacity-bookings"),
        (Method::GET, "/v1/capacity-bookings/not-a-booking"),
        (Method::POST, "/v1/capacity-bookings/not-a-booking:release"),
        (Method::GET, "/v1/reserved-capacity/snapshot"),
    ] {
        let response = client
            .request(method, format!("{}{}", control_proxy.url(), path))
            .send()
            .await
            .expect("call split reserved control route without a bearer");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "split reserved control route {path} accepted no bearer"
        );
    }

    let booking_bytes = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &current_epoch_start(now),
        5_000_000,
    );
    let booking = create_booking(
        &client,
        &control_proxy.url(),
        "split-router-booking-key-0001",
        &booking_bytes,
    )
    .await;
    let dispatch_bytes = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "shared authority"}]
    }))
    .unwrap();
    let response = post_reserved(
        &client,
        &provider_proxy.url(),
        "/v1/messages",
        &booking.booking_id,
        "split-router-dispatch-key-0001",
        &dispatch_bytes,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _: Value = response.json().await.unwrap();
    let terminal = service
        .get_booking(&booking.booking_id, now_ms_pub())
        .expect("read booking created through split control router");
    assert_eq!(terminal.active_dispatches, 0);
    assert!(terminal.committed_final_micros > 0);
    assert_eq!(reserved_captures.len(), 1);
    assert_eq!(legacy_captures.len(), 0);
    assert!(service.conservation_audit().unwrap().ok);

    provider_proxy.stop().await;
    control_proxy.stop().await;
    reserved_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_replays_precede_closed_epoch_and_missing_credential_readiness() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/messages", post(reserved_upstream))
            .route("/v1/responses", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let reserved_url = reserved_server.url();
    let _env = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &reserved_url),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &reserved_url),
    ]);

    let scratch = ScratchDir::new("reserved-replay-before-readiness");
    let now = now_ms_pub();
    let policy = policy();
    let authority = "local-install:reserved-replay-before-readiness";
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        authority.to_owned(),
        now,
    )
    .expect("open ready reserved authority");
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(service.clone())),
    )
    .expect("construct initial reserved proxy");
    let proxy_server = TestServer::start(app).await;
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let epoch_start = current_epoch_start(now);
    let booking_bytes = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &epoch_start,
        5_000_000,
    );
    let original_booking = create_booking(
        &client,
        &proxy_server.url(),
        "closed-epoch-booking-key-0001",
        &booking_bytes,
    )
    .await;
    let dispatch_bytes = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "durable replay"}]
    }))
    .unwrap();
    let original_dispatch = post_reserved(
        &client,
        &proxy_server.url(),
        "/v1/messages",
        &original_booking.booking_id,
        "closed-epoch-dispatch-key-0001",
        &dispatch_bytes,
    )
    .await;
    assert_eq!(original_dispatch.status(), StatusCode::OK);
    let _: Value = original_dispatch.json().await.unwrap();
    assert_eq!(reserved_captures.len(), 1);
    assert_eq!(legacy_captures.len(), 0);

    let epoch_ms = EPOCH_SECS * 1_000;
    let epoch_end_ms = (now / epoch_ms + 1) * epoch_ms;
    service
        .close_expired_bookings(epoch_end_ms + 1, 16)
        .expect("close the seeded epoch before reopen");
    let closed = service
        .get_booking(&original_booking.booking_id, epoch_end_ms + 1)
        .expect("read closed booking");
    assert!(closed.epoch_closed);
    assert!(closed.state.is_terminal());

    proxy_server.stop().await;
    drop(service);
    reserved_captures.clear();

    let reopened = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials_without_anthropic(),
        authority.to_owned(),
        epoch_end_ms + 2,
    )
    .expect("reopen the same authority without Anthropic credentials");
    assert_eq!(
        reopened.capability_status(ReservedProvider::Anthropic),
        CapabilityStatus::CredentialMissing
    );
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(reopened)),
    )
    .expect("construct degraded replay proxy");
    let replay_server = TestServer::start(app).await;
    let replay_url = replay_server.url();

    let booking_replay = client
        .post(format!("{replay_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "closed-epoch-booking-key-0001")
        .header("content-digest", digest(&booking_bytes))
        .header("content-type", "application/json")
        .body(booking_bytes.clone())
        .send()
        .await
        .expect("replay closed booking");
    assert_eq!(booking_replay.status(), StatusCode::CREATED);
    assert_eq!(
        booking_replay.json::<BookingResource>().await.unwrap(),
        original_booking,
        "the accepted create receipt changed after epoch closure and credential loss"
    );

    let conflicting_booking_bytes = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &epoch_start,
        4_999_999,
    );
    let booking_conflict = client
        .post(format!("{replay_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "closed-epoch-booking-key-0001")
        .header("content-digest", digest(&conflicting_booking_bytes))
        .header("content-type", "application/json")
        .body(conflicting_booking_bytes)
        .send()
        .await
        .expect("submit conflicting closed booking replay");
    assert_eq!(booking_conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        booking_conflict.json::<Value>().await.unwrap()["code"],
        ErrorCode::IdempotencyConflict.as_str()
    );

    let dispatch_replay = replay_dispatch(
        &client,
        &replay_url,
        "/v1/messages",
        &original_booking.booking_id,
        "closed-epoch-dispatch-key-0001",
        &dispatch_bytes,
    )
    .await;
    assert_eq!(dispatch_replay.state, DispatchState::Final);
    assert_eq!(reserved_captures.len(), 0);
    assert_eq!(legacy_captures.len(), 0);

    let conflicting_dispatch_bytes = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "different bytes"}]
    }))
    .unwrap();
    let dispatch_conflict = post_reserved(
        &client,
        &replay_url,
        "/v1/messages",
        &original_booking.booking_id,
        "closed-epoch-dispatch-key-0001",
        &conflicting_dispatch_bytes,
    )
    .await;
    assert_eq!(dispatch_conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        dispatch_conflict.json::<Value>().await.unwrap()["code"],
        ErrorCode::IdempotencyConflict.as_str()
    );
    assert_eq!(reserved_captures.len(), 0);
    assert_eq!(legacy_captures.len(), 0);

    replay_server.stop().await;
    reserved_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_and_provider_live_path_is_exact_bounded_and_legacy_independent() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    // The service is a sibling authority. This exact provider and snapshot
    // path proves legacy routing neither fulfills nor intercepts a
    // booking-bound request.

    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/messages", post(reserved_upstream))
            .route("/v1/responses", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let reserved_url = reserved_server.url();
    let _env = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &reserved_url),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &reserved_url),
    ]);

    let scratch = ScratchDir::new("reserved-proxy-live-path");
    let now = now_ms_pub();
    let policy = policy();
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        "local-install:reserved-proxy-fixture".to_owned(),
        now,
    )
    .expect("open reserved-capacity authority");
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(service.clone())),
    )
    .expect("construct reserved-capacity proxy app");
    let proxy_server = TestServer::start(app).await;
    let proxy_url = proxy_server.url();
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let unauthenticated = client
        .get(format!("{proxy_url}/v1/reserved-capacity/capabilities"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    let capabilities: Value = client
        .get(format!("{proxy_url}/v1/reserved-capacity/capabilities"))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(capabilities["pools"]
        .as_array()
        .unwrap()
        .iter()
        .all(|pool| pool["status"] == CapabilityStatus::Ready.as_str()));

    // Prime the real Codex models cache, prove the ordinary request hits it,
    // then attach a booking header. Exclusive binding must bypass that cached
    // legacy shortcut and reach reserved route validation instead.
    let models_url = format!("{proxy_url}/backend-api/codex/models");
    let models = client
        .get(&models_url)
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), StatusCode::OK);
    let cached_models = client
        .get(&models_url)
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(cached_models.status(), StatusCode::OK);
    assert_eq!(
        cached_models
            .headers()
            .get("x-throttle-cache")
            .and_then(|value| value.to_str().ok()),
        Some("hit")
    );
    let legacy_attempts_before_bound_models = legacy_captures.len();
    let bound_models = client
        .get(&models_url)
        .header("x-api-key", CONTROL_KEY)
        .header(
            "x-throttle-capacity-booking",
            "exclusive-binding-route-probe",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bound_models.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bound_models.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedRoute.as_str()
    );
    assert_eq!(
        legacy_captures.len(),
        legacy_attempts_before_bound_models,
        "booking-bound models request entered a legacy shortcut/upstream"
    );
    legacy_captures.clear();

    let epoch_start = current_epoch_start(now);
    let anthropic_booking_body = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &epoch_start,
        5_000_000,
    );
    let invalid_digest = client
        .post(format!("{proxy_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "anthropic-booking-key-0001")
        .header("content-digest", digest(b"different booking bytes"))
        .header("content-type", "application/json")
        .body(anthropic_booking_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_digest.status(), StatusCode::BAD_REQUEST);
    let invalid_digest_body: Value = invalid_digest.json().await.unwrap();
    assert_eq!(
        invalid_digest_body["code"],
        ErrorCode::InvalidDigest.as_str()
    );

    let anthropic_booking = create_booking(
        &client,
        &proxy_url,
        "anthropic-booking-key-0001",
        &anthropic_booking_body,
    )
    .await;
    let booking_replay = create_booking(
        &client,
        &proxy_url,
        "anthropic-booking-key-0001",
        &anthropic_booking_body,
    )
    .await;
    assert_eq!(booking_replay.booking_id, anthropic_booking.booking_id);

    let conflicting_booking_body = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &epoch_start,
        4_999_999,
    );
    let conflict = client
        .post(format!("{proxy_url}/v1/capacity-bookings"))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "anthropic-booking-key-0001")
        .header("content-digest", digest(&conflicting_booking_body))
        .header("content-type", "application/json")
        .body(conflicting_booking_body)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict_body: Value = conflict.json().await.unwrap();
    assert_eq!(
        conflict_body["code"],
        ErrorCode::IdempotencyConflict.as_str()
    );

    let unpriced_anthropic_booking_body = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-future-premium",
        &epoch_start,
        5_000_000,
    );
    let unpriced_anthropic_booking = create_booking(
        &client,
        &proxy_url,
        "anthropic-unpriced-booking-0002",
        &unpriced_anthropic_booking_body,
    )
    .await;
    let unpriced_anthropic_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-future-premium",
        "messages": [{"role": "user", "content": "must not inherit Sonnet pricing"}]
    }))
    .unwrap();
    let attempts_before_unpriced_anthropic = reserved_captures.len();
    let unpriced_anthropic = post_reserved(
        &client,
        &proxy_url,
        "/v1/messages",
        &unpriced_anthropic_booking.booking_id,
        "anthropic-unpriced-dispatch-0002",
        &unpriced_anthropic_body,
    )
    .await;
    assert_eq!(unpriced_anthropic.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        unpriced_anthropic.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedModel.as_str()
    );
    assert_eq!(
        reserved_captures.len(),
        attempts_before_unpriced_anthropic,
        "configured Anthropic lookalike inherited a family price and reached upstream"
    );

    let anthropic_refusals = [
        (
            "anthropic-service-tier-refusal-0008",
            json!({
                "model": "claude-sonnet-5",
                "service_tier": "auto",
                "messages": [{"role": "user", "content": "tier selection is unmodeled"}]
            }),
        ),
        (
            "anthropic-speed-refusal-0001",
            json!({
                "model": "claude-sonnet-5",
                "speed": "fast",
                "messages": [{"role": "user", "content": "premium speed"}]
            }),
        ),
        (
            "anthropic-cache-ttl-refusal-0002",
            json!({
                "model": "claude-sonnet-5",
                "messages": [{
                    "role": "user",
                    "content": [{
                        "type": "text",
                        "text": "one hour cache",
                        "cache_control": {"type": "ephemeral", "ttl": "1h"}
                    }]
                }]
            }),
        ),
        (
            "anthropic-hosted-tool-refusal-0003",
            json!({
                "model": "claude-sonnet-5",
                "messages": [{"role": "user", "content": "search"}],
                "tools": [{"type": "web_search_20250305", "name": "web_search"}]
            }),
        ),
        (
            "anthropic-url-source-refusal-0004",
            json!({
                "model": "claude-sonnet-5",
                "messages": [{
                    "role": "user",
                    "content": [{
                        "type": "image",
                        "source": {"type": "url", "url": "https://example.invalid/large.png"}
                    }]
                }]
            }),
        ),
        (
            "anthropic-mcp-refusal-0005",
            json!({
                "model": "claude-sonnet-5",
                "messages": [{"role": "user", "content": "remote tool"}],
                "mcp_servers": [{"type": "url", "url": "https://example.invalid/mcp"}]
            }),
        ),
    ];
    for (idempotency_key, body) in anthropic_refusals {
        assert_reserved_body_refused(
            &client,
            &proxy_url,
            &service,
            &reserved_captures,
            &legacy_captures,
            "/v1/messages",
            &anthropic_booking.booking_id,
            idempotency_key,
            serde_json::to_vec(&body).unwrap(),
        )
        .await;
    }

    let long_context_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "long context"}]
    }))
    .unwrap();
    let attempts_before_long_context = reserved_captures.len();
    let long_context = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("x-api-key", CONTROL_KEY)
        .header("x-throttle-capacity-booking", &anthropic_booking.booking_id)
        .header("idempotency-key", "anthropic-long-context-refusal-0006")
        .header("content-digest", digest(&long_context_body))
        .header("anthropic-beta", "context-1m-2025-08-07")
        .header("content-type", "application/json")
        .body(long_context_body)
        .send()
        .await
        .unwrap();
    assert_eq!(long_context.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        long_context.json::<Value>().await.unwrap()["code"],
        ErrorCode::InvalidRequest.as_str()
    );
    assert_eq!(reserved_captures.len(), attempts_before_long_context);

    let unknown_anthropic_beta_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "future beta pricing"}]
    }))
    .unwrap();
    let attempts_before_unknown_anthropic_beta = reserved_captures.len();
    let unknown_anthropic_beta = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("x-api-key", CONTROL_KEY)
        .header("x-throttle-capacity-booking", &anthropic_booking.booking_id)
        .header("idempotency-key", "anthropic-unknown-beta-refusal-0007")
        .header("content-digest", digest(&unknown_anthropic_beta_body))
        .header("anthropic-beta", "future-premium-mode-2099-01-01")
        .header("content-type", "application/json")
        .body(unknown_anthropic_beta_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_anthropic_beta.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        unknown_anthropic_beta.json::<Value>().await.unwrap()["code"],
        ErrorCode::InvalidRequest.as_str()
    );
    assert_eq!(
        reserved_captures.len(),
        attempts_before_unknown_anthropic_beta,
        "unmodeled Anthropic beta control reached upstream"
    );

    let anthropic_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "hello"}],
        "tools": [{
            "name": "client_weather",
            "description": "client-executed fixture",
            "input_schema": {"type": "object", "properties": {}}
        }]
    }))
    .unwrap();
    let anthropic_response = post_reserved(
        &client,
        &proxy_url,
        "/v1/messages",
        &anthropic_booking.booking_id,
        "anthropic-dispatch-key-0001",
        &anthropic_body,
    )
    .await;
    assert_eq!(anthropic_response.status(), StatusCode::OK);
    assert_provider_credential_headers_sanitized(&anthropic_response);
    let _: Value = anthropic_response.json().await.unwrap();
    assert_eq!(reserved_captures.len(), 1);
    assert_eq!(
        legacy_captures.len(),
        0,
        "reserved routing sent a booking-bound request through legacy fallback"
    );

    let anthropic_attempt = reserved_captures.all().remove(0);
    assert_eq!(anthropic_attempt.method, Method::POST);
    assert_eq!(anthropic_attempt.path, "/v1/messages");
    assert_eq!(
        header(&anthropic_attempt, "authorization").and_then(|value| value.strip_prefix("Bearer ")),
        Some(ANTHROPIC_KEY)
    );
    assert_eq!(
        anthropic_attempt
            .headers
            .get_all("authorization")
            .iter()
            .count(),
        1
    );
    assert_eq!(
        header(&anthropic_attempt, "anthropic-version"),
        Some("2023-06-01")
    );
    for forbidden in [
        "x-api-key",
        "x-throttle-capacity-booking",
        "idempotency-key",
        "content-digest",
    ] {
        assert!(
            header(&anthropic_attempt, forbidden).is_none(),
            "client authority header {forbidden} reached Anthropic"
        );
    }
    let anthropic_upstream_body: Value = serde_json::from_slice(&anthropic_attempt.body).unwrap();
    assert_eq!(anthropic_upstream_body["model"], "claude-sonnet-5");
    assert_eq!(anthropic_upstream_body["max_tokens"], 64);

    let anthropic_after = service
        .get_booking(&anthropic_booking.booking_id, now_ms_pub())
        .unwrap();
    let expected_anthropic_micros = strict_api_cost_micros_at(
        "claude-sonnet-5",
        false,
        TokenSpend {
            input: 2,
            cache_read: 3,
            cache_creation: 4,
            cache_creation_1h: 0,
            output: 5,
        },
    )
    .unwrap()
    .unwrap()
    .0;
    assert_eq!(
        anthropic_after.committed_final_micros, expected_anthropic_micros,
        "live Anthropic terminal must price all four usage classes exactly"
    );
    assert_eq!(anthropic_after.provisional_consumed_micros, 0);

    let replay = post_reserved(
        &client,
        &proxy_url,
        "/v1/messages",
        &anthropic_booking.booking_id,
        "anthropic-dispatch-key-0001",
        &anthropic_body,
    )
    .await;
    assert_eq!(replay.status(), StatusCode::CONFLICT);
    assert_eq!(
        replay.json::<Value>().await.unwrap()["code"],
        "duplicate_dispatch"
    );
    assert_eq!(
        reserved_captures.len(),
        1,
        "replay opened a second provider handoff"
    );

    let wrong_model_body = serde_json::to_vec(&json!({
        "model": "claude-unknown-fixture",
        "messages": [{"role": "user", "content": "wrong model"}]
    }))
    .unwrap();
    let wrong_model = post_reserved(
        &client,
        &proxy_url,
        "/v1/messages",
        &anthropic_booking.booking_id,
        "anthropic-wrong-model-0002",
        &wrong_model_body,
    )
    .await;
    assert_eq!(wrong_model.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        wrong_model.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedModel.as_str()
    );
    assert_eq!(reserved_captures.len(), 1);
    assert_eq!(
        legacy_captures.len(),
        0,
        "wrong model fell into legacy routing"
    );

    let wrong_route = post_reserved(
        &client,
        &proxy_url,
        "/v1/messages/count_tokens",
        &anthropic_booking.booking_id,
        "anthropic-wrong-route-0003",
        &anthropic_body,
    )
    .await;
    assert_eq!(wrong_route.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        wrong_route.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedRoute.as_str()
    );
    assert_eq!(reserved_captures.len(), 1);
    assert_eq!(
        legacy_captures.len(),
        0,
        "wrong route fell into legacy routing"
    );

    let openai_booking_body =
        booking_body(ReservedProvider::OpenAi, "gpt-5.4", &epoch_start, 5_000_000);
    let openai_booking = create_booking(
        &client,
        &proxy_url,
        "openai-booking-key-0001",
        &openai_booking_body,
    )
    .await;

    let unpriced_openai_booking_body = booking_body(
        ReservedProvider::OpenAi,
        "gpt-5.4-premium-unknown",
        &epoch_start,
        5_000_000,
    );
    let unpriced_openai_booking = create_booking(
        &client,
        &proxy_url,
        "openai-unpriced-booking-0002",
        &unpriced_openai_booking_body,
    )
    .await;
    let unpriced_openai_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4-premium-unknown",
        "input": "must not inherit GPT family pricing"
    }))
    .unwrap();
    let attempts_before_unpriced_openai = reserved_captures.len();
    let unpriced_openai = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &unpriced_openai_booking.booking_id,
        "openai-unpriced-dispatch-0002",
        &unpriced_openai_body,
    )
    .await;
    assert_eq!(unpriced_openai.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        unpriced_openai.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedModel.as_str()
    );
    assert_eq!(
        reserved_captures.len(),
        attempts_before_unpriced_openai,
        "configured OpenAI lookalike inherited a family price and reached upstream"
    );

    let openai_refusals = [
        (
            "openai-priority-tier-refusal-0001",
            json!({
                "model": "gpt-5.4",
                "input": "premium tier",
                "service_tier": "priority"
            }),
        ),
        (
            "openai-hosted-tool-refusal-0002",
            json!({
                "model": "gpt-5.4",
                "input": "search",
                "tools": [{"type": "web_search_preview"}]
            }),
        ),
        (
            "openai-previous-response-refusal-0003",
            json!({
                "model": "gpt-5.4",
                "input": "continue",
                "previous_response_id": "resp_provider_hosted_context"
            }),
        ),
        (
            "openai-stored-prompt-refusal-0004",
            json!({
                "model": "gpt-5.4",
                "prompt": {"id": "pmpt_provider_hosted", "version": "1"},
                "input": "expand stored prompt"
            }),
        ),
        (
            "openai-remote-image-refusal-0005",
            json!({
                "model": "gpt-5.4",
                "input": [{
                    "role": "user",
                    "content": [{
                        "type": "input_image",
                        "image_url": "https://example.invalid/large.png"
                    }]
                }]
            }),
        ),
        (
            "openai-file-id-refusal-0006",
            json!({
                "model": "gpt-5.4",
                "input": [{
                    "role": "user",
                    "content": [{"type": "input_file", "file_id": "file_provider_hosted"}]
                }]
            }),
        ),
        (
            "openai-input-audio-refusal-0007",
            json!({
                "model": "gpt-5.4",
                "input": [{
                    "role": "user",
                    "content": [{
                        "type": "input_audio",
                        "input_audio": {"data": "ZmFrZQ==", "format": "wav"}
                    }]
                }]
            }),
        ),
        (
            "openai-output-audio-refusal-0008",
            json!({
                "model": "gpt-5.4",
                "input": "speak",
                "modalities": ["text", "audio"],
                "audio": {"voice": "alloy", "format": "wav"}
            }),
        ),
        (
            "openai-store-refusal-0009",
            json!({
                "model": "gpt-5.4",
                "input": "persist",
                "store": true
            }),
        ),
        (
            "openai-background-refusal-0010",
            json!({
                "model": "gpt-5.4",
                "input": "continue after disconnect",
                "background": true
            }),
        ),
        (
            "openai-cache-retention-refusal-0011",
            json!({
                "model": "gpt-5.4",
                "input": "persist cache",
                "prompt_cache_options": {"ttl": "24h"}
            }),
        ),
        (
            "openai-hosted-agent-refusal-0012",
            json!({
                "model": "gpt-5.4",
                "input": "delegate provider-side",
                "agent": {"type": "manager"}
            }),
        ),
        (
            "openai-context-management-refusal-0013",
            json!({
                "model": "gpt-5.4",
                "input": "compact provider-side",
                "context_management": {"type": "compaction"}
            }),
        ),
    ];
    for (idempotency_key, body) in openai_refusals {
        assert_reserved_body_refused(
            &client,
            &proxy_url,
            &service,
            &reserved_captures,
            &legacy_captures,
            "/backend-api/codex/responses",
            &openai_booking.booking_id,
            idempotency_key,
            serde_json::to_vec(&body).unwrap(),
        )
        .await;
    }

    let unknown_openai_beta_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4",
        "input": "future beta pricing"
    }))
    .unwrap();
    let attempts_before_unknown_openai_beta = reserved_captures.len();
    let unknown_openai_beta = client
        .post(format!("{proxy_url}/backend-api/codex/responses"))
        .header("x-api-key", CONTROL_KEY)
        .header("x-throttle-capacity-booking", &openai_booking.booking_id)
        .header("idempotency-key", "openai-unknown-beta-refusal-0007")
        .header("content-digest", digest(&unknown_openai_beta_body))
        .header("openai-beta", "future-premium-mode=v99")
        .header("content-type", "application/json")
        .body(unknown_openai_beta_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_openai_beta.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        unknown_openai_beta.json::<Value>().await.unwrap()["code"],
        ErrorCode::InvalidRequest.as_str()
    );
    assert_eq!(
        reserved_captures.len(),
        attempts_before_unknown_openai_beta,
        "unmodeled OpenAI beta control reached upstream"
    );

    let wrong_provider_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4",
        "input": "wrong provider"
    }))
    .unwrap();
    let wrong_provider = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &anthropic_booking.booking_id,
        "openai-wrong-booking-0001",
        &wrong_provider_body,
    )
    .await;
    assert_eq!(wrong_provider.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        wrong_provider.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedRoute.as_str()
    );
    assert_eq!(
        reserved_captures.len(),
        1,
        "provider mismatch reached a socket"
    );

    let openai_final_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4",
        "input": "definitive",
        "tools": [{
            "type": "function",
            "name": "client_weather",
            "description": "client-executed fixture",
            "parameters": {"type": "object", "properties": {}}
        }]
    }))
    .unwrap();
    let openai_final_response = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &openai_booking.booking_id,
        "openai-dispatch-final-0001",
        &openai_final_body,
    )
    .await;
    assert_eq!(openai_final_response.status(), StatusCode::OK);
    assert_provider_credential_headers_sanitized(&openai_final_response);
    let _: Value = openai_final_response.json().await.unwrap();

    let openai_attempt = reserved_captures
        .all()
        .into_iter()
        .find(|attempt| {
            serde_json::from_slice::<Value>(&attempt.body)
                .ok()
                .is_some_and(|body| body["input"] == "definitive")
        })
        .expect("captured definitive OpenAI attempt");
    assert_eq!(openai_attempt.method, Method::POST);
    assert_eq!(openai_attempt.path, "/v1/responses");
    assert_eq!(
        header(&openai_attempt, "authorization"),
        Some("Bearer reserved-openai-upstream-fixture")
    );
    assert_eq!(
        header(&openai_attempt, "x-client-request-id"),
        Some("preserved-request-metadata")
    );
    for forbidden in [
        "x-api-key",
        "openai-project",
        "x-codex-fixture",
        "x-throttle-capacity-booking",
        "idempotency-key",
        "content-digest",
    ] {
        assert!(
            header(&openai_attempt, forbidden).is_none(),
            "client authority header {forbidden} reached OpenAI"
        );
    }
    let openai_upstream_body: Value = serde_json::from_slice(&openai_attempt.body).unwrap();
    assert_eq!(openai_upstream_body["max_output_tokens"], 64);
    assert_eq!(
        openai_upstream_body["store"], false,
        "reserved OpenAI requests must override the provider's stored-response default"
    );
    let after_final = service
        .get_booking(&openai_booking.booking_id, now_ms_pub())
        .unwrap();
    let expected_openai_micros = strict_api_cost_micros_at(
        "gpt-5.4",
        false,
        TokenSpend {
            input: 5,
            cache_read: 2,
            cache_creation: 0,
            cache_creation_1h: 0,
            output: 11,
        },
    )
    .unwrap()
    .unwrap()
    .0;
    assert_eq!(
        after_final.committed_final_micros, expected_openai_micros,
        "live Responses terminal must split cached input before exact pricing"
    );
    assert_eq!(after_final.provisional_consumed_micros, 0);

    let openai_provisional_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "provisional"})).unwrap();
    let openai_provisional_response = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &openai_booking.booking_id,
        "openai-dispatch-provisional-0002",
        &openai_provisional_body,
    )
    .await;
    assert_eq!(openai_provisional_response.status(), StatusCode::OK);
    let _: Value = openai_provisional_response.json().await.unwrap();
    let after_provisional = service
        .get_booking(&openai_booking.booking_id, now_ms_pub())
        .unwrap();
    assert_eq!(
        after_provisional.committed_final_micros,
        after_final.committed_final_micros
    );
    assert!(
        after_provisional.provisional_consumed_micros > 0,
        "an absent usage object was incorrectly accepted as definitive zero"
    );

    let openai_reject_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "reject"})).unwrap();
    let reject = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &openai_booking.booking_id,
        "openai-dispatch-reject-0003",
        &openai_reject_body,
    )
    .await;
    assert_eq!(reject.status(), StatusCode::SERVICE_UNAVAILABLE);
    let reject_text = reject.text().await.unwrap();
    assert!(reject_text.contains(ErrorCode::ProviderUnavailable.as_str()));
    for secret in [
        PROVIDER_REJECTION_SECRET,
        ANTHROPIC_KEY,
        OPENAI_KEY,
        CALLER_BEARER,
    ] {
        assert!(
            !reject_text.contains(secret),
            "provider rejection exposed secret material to the client"
        );
    }
    let attempts_after_reject = reserved_captures.len();
    let reject_replay = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &openai_booking.booking_id,
        "openai-dispatch-reject-0003",
        &openai_reject_body,
    )
    .await;
    assert_eq!(reject_replay.status(), StatusCode::CONFLICT);
    assert_eq!(
        reserved_captures.len(),
        attempts_after_reject,
        "terminal rejection replay retried the provider"
    );
    assert_eq!(
        reserved_captures.len(),
        4,
        "a reserved dispatch retried upstream"
    );
    assert_eq!(
        legacy_captures.len(),
        0,
        "reserved refusal fell back to legacy"
    );

    // Cancel after the fake provider has observed the request, which proves the
    // durable SUBMITTING marker preceded the socket effect. The handler future
    // must be drop-safe: full hold becomes provisional and concurrency returns
    // without waiting for daemon restart.
    let before_cancel = service
        .get_booking(&openai_booking.booking_id, now_ms_pub())
        .unwrap();
    let cancel_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4",
        "input": "cancel"
    }))
    .unwrap();
    let cancel_client = client.clone();
    let cancel_proxy_url = proxy_url.clone();
    let cancel_booking_id = openai_booking.booking_id.clone();
    let cancel_task = tokio::spawn(async move {
        post_reserved(
            &cancel_client,
            &cancel_proxy_url,
            "/backend-api/codex/responses",
            &cancel_booking_id,
            "openai-dispatch-cancel-0004",
            &cancel_body,
        )
        .await
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        reserved_captures.cancellation_seen.notified(),
    )
    .await
    .expect("cancel fixture reached provider after durable handoff");
    cancel_task.abort();
    let _ = cancel_task.await;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let cancelled_booking = loop {
        let booking = service
            .get_booking(&openai_booking.booking_id, now_ms_pub())
            .unwrap();
        if booking.active_dispatches == 0
            && booking.provisional_consumed_micros > before_cancel.provisional_consumed_micros
        {
            break Some(booking);
        }
        if tokio::time::Instant::now() >= deadline {
            break None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    reserved_captures.cancellation_release.notify_one();
    let cancelled_booking = cancelled_booking
        .expect("cancelled SUBMITTING dispatch remained live instead of completing provisionally");
    assert_eq!(cancelled_booking.active_dispatches, 0);

    // Drive the bounded Reserved snapshot owned by this in-process authority.
    // Fleet has an independent production-router contract.
    let snapshot_response = client
        .get(format!(
            "{proxy_url}/v1/reserved-capacity/snapshot?events_after=0&limit=2"
        ))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(snapshot_response.status(), StatusCode::OK);
    let snapshot_text = snapshot_response.text().await.unwrap();
    let snapshot: Value = serde_json::from_str(&snapshot_text).unwrap();
    assert!(snapshot["events"].as_array().unwrap().len() <= 2);
    assert_eq!(snapshot["events_truncated"], true);
    assert_eq!(
        legacy_captures.len(),
        0,
        "reserved provider or snapshot work fell through to legacy routing"
    );
    for secret in [
        PROVIDER_REJECTION_SECRET,
        ANTHROPIC_KEY,
        OPENAI_KEY,
        CALLER_BEARER,
        CONTROL_KEY,
    ] {
        assert!(
            !snapshot_text.contains(secret),
            "reserved snapshot exposed credential or provider-body material"
        );
    }

    // Drive the shipped monitor client against the production combined router,
    // not a synthetic Fetched fixture. The second request must advance from the
    // first response's source cursor and receive an empty event delta while
    // preserving the authoritative cursor.
    let (monitor_tx, mut monitor_rx) = tokio::sync::mpsc::unbounded_channel();
    let monitor = spawn_poller(proxy_url.clone(), Some(CONTROL_KEY.to_owned()), monitor_tx);
    let polled = tokio::time::timeout(std::time::Duration::from_secs(6), async {
        let mut snapshots = Vec::new();
        while snapshots.len() < 2 {
            match monitor_rx.recv().await {
                Some(Fetched::ReservedSnapshot(snapshot)) => snapshots.push(snapshot),
                Some(_) => {}
                None => panic!("production monitor poller stopped before Reserved snapshots"),
            }
        }
        snapshots
    })
    .await
    .expect("production monitor poller did not decode two Reserved snapshots");
    monitor.abort();
    assert_eq!(polled[0].schema, "throttle.reserved-capacity.v1");
    assert!(polled[0].event_cursor > 0);
    assert_eq!(polled[1].event_cursor, polled[0].event_cursor);
    assert!(
        polled[1].events.is_empty(),
        "cursor-local monitor loop re-delivered events after advancing"
    );
    assert!(service.conservation_audit().unwrap().ok);

    // Share-mode config with no operator remote_key used to make both dialect
    // authorizers no-ops. A booking header must still require the managed local
    // data bearer before any pre-body shortcut or booking lookup can run.
    let mut shared_config = proxy_config(legacy_server.url(), &policy);
    shared_config.server.host = "0.0.0.0".to_owned();
    shared_config.server.remote_key = None;
    let (shared_app, _, _) = create_app_with_state_and_reserved_capacity(
        shared_config,
        StateStore::new_empty(),
        None,
        Some(Arc::new(service.clone())),
    )
    .unwrap();
    let shared_server = TestServer::start(shared_app).await;
    let shared_models_url = format!("{}/backend-api/codex/models", shared_server.url());
    let unauthenticated_booking = client
        .get(&shared_models_url)
        .header("x-throttle-capacity-booking", "shared-auth-route-probe")
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated_booking.status(), StatusCode::UNAUTHORIZED);
    let managed_codex = isolated_install_identity::managed_local_client_token("codex");
    let authenticated_booking = client
        .get(&shared_models_url)
        .bearer_auth(managed_codex)
        .header("x-throttle-capacity-booking", "shared-auth-route-probe")
        .send()
        .await
        .unwrap();
    assert_eq!(authenticated_booking.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        authenticated_booking.json::<Value>().await.unwrap()["code"],
        ErrorCode::UnsupportedRoute.as_str()
    );
    shared_server.stop().await;

    proxy_server.stop().await;
    reserved_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extreme_definitive_stream_usage_degrades_without_stranding_submitting() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/messages", post(reserved_upstream))
            .route("/v1/responses", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let reserved_url = reserved_server.url();
    let _env = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &reserved_url),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &reserved_url),
    ]);

    let scratch = ScratchDir::new("reserved-extreme-stream-usage");
    let now = now_ms_pub();
    let policy = policy();
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        "local-install:reserved-extreme-stream-usage".to_owned(),
        now,
    )
    .expect("open extreme-stream reserved authority");
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        proxy_config(legacy_server.url(), &policy),
        StateStore::new_empty(),
        None,
        Some(Arc::new(service.clone())),
    )
    .expect("construct extreme-stream reserved proxy");
    let proxy_server = TestServer::start(app).await;
    let proxy_url = proxy_server.url();
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let booking_bytes = booking_body(
        ReservedProvider::OpenAi,
        "gpt-5.4",
        &current_epoch_start(now),
        5_000_000,
    );
    let booking = create_booking(
        &client,
        &proxy_url,
        "extreme-stream-booking-key-0001",
        &booking_bytes,
    )
    .await;
    let request_body = serde_json::to_vec(&json!({
        "model": "gpt-5.4",
        "input": "stream-extreme-usage",
        "stream": true
    }))
    .unwrap();
    let expected_actual = strict_api_cost_micros_at(
        "gpt-5.4",
        false,
        TokenSpend {
            input: 1,
            output: EXTREME_OUTPUT_TOKENS,
            ..TokenSpend::default()
        },
    )
    .expect("extreme fixture cost must remain inside the u64 money unit")
    .expect("gpt-5.4 must remain exactly priced")
    .0;
    assert!(
        expected_actual > i64::MAX as u64,
        "the regression fixture must cross SQLite's signed integer boundary"
    );

    let before = service
        .get_booking(&booking.booking_id, now_ms_pub())
        .unwrap();
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &booking.booking_id,
        "extreme-stream-dispatch-key-0001",
        &request_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .bytes()
        .await
        .expect("consume the provider's extreme definitive SSE terminal");
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(
        reserved_captures.len(),
        attempts + 1,
        "the production SSE detector did not reach exactly one provider attempt"
    );

    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        "/backend-api/codex/responses",
        &booking.booking_id,
        "extreme-stream-dispatch-key-0001",
        &request_body,
    )
    .await;
    assert_eq!(
        reserved_captures.len(),
        attempts + 1,
        "an extreme-usage replay retried the provider"
    );
    assert_provisional_transition(
        &before,
        &after,
        &receipt,
        "actual_exceeded_hold",
        "definitive",
    );
    assert_eq!(
        service.capability_status(ReservedProvider::OpenAi),
        CapabilityStatus::Degraded,
        "an actual above the durable hold must latch the pool degraded"
    );

    let snapshot = service
        .snapshot(now_ms_pub(), 0, None)
        .expect("read the bounded snapshot after extreme usage");
    let event = snapshot
        .events
        .iter()
        .find(|event| event.kind == "actual_exceeded_hold")
        .expect("extreme usage must append a visible integrity event");
    assert_eq!(
        event.payload["reported_actual_micros"].as_u64(),
        Some(expected_actual),
        "the integrity event must retain the full unsigned reported amount"
    );
    assert_eq!(
        event.payload["held_micros"].as_u64(),
        Some(receipt.held_micros)
    );
    assert!(snapshot
        .alerts
        .iter()
        .any(|alert| alert.code == ErrorCode::ActualExceededHold.as_str()));
    assert!(
        service.conservation_audit().unwrap().ok,
        "extreme usage must consume only the signed hard hold and conserve authority"
    );
    assert_eq!(
        legacy_captures.len(),
        0,
        "the reserved extreme-usage path fell through to legacy"
    );

    proxy_server.stop().await;
    reserved_server.stop().await;
    legacy_server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_reserved_terminal_shapes_conserve_holds_and_never_retry_upstream() {
    let _upstream_env = UPSTREAM_ENV_LOCK.lock().await;
    let reserved_captures = Captures::default();
    let reserved_server = TestServer::start(
        Router::new()
            .route("/v1/messages", post(reserved_upstream))
            .route("/v1/responses", post(reserved_upstream))
            .with_state(reserved_captures.clone()),
    )
    .await;
    let legacy_captures = Captures::default();
    let legacy_server = TestServer::start(
        Router::new()
            .fallback(legacy_upstream)
            .with_state(legacy_captures.clone()),
    )
    .await;
    let reserved_url = reserved_server.url();
    let _env = EnvRestore::set(&[
        ("THROTTLE_TEST_UPSTREAM", &reserved_url),
        ("THROTTLE_TEST_UPSTREAM_CODEX", &reserved_url),
    ]);

    let scratch = ScratchDir::new("reserved-real-terminal-shapes");
    let now = now_ms_pub();
    let policy = policy();
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy.clone(),
        credentials(),
        "local-install:reserved-terminal-shapes".to_owned(),
        now,
    )
    .expect("open terminal-shape authority");
    let mut config = proxy_config(legacy_server.url(), &policy);
    config.server.connect_timeout_secs = 1;
    config.server.stream_idle_timeout_secs = Some(1);
    let (app, _, _) = create_app_with_state_and_reserved_capacity(
        config,
        StateStore::new_empty(),
        None,
        Some(Arc::new(service.clone())),
    )
    .expect("construct terminal-shape proxy");
    let proxy_server = TestServer::start(app).await;
    let proxy_url = proxy_server.url();
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    // This matrix deliberately drives ten unique OpenAI dispatches: every
    // terminal shape, including the refused-connect handoff, consumes one
    // durable start. Book exactly those ten so a fixture ceiling cannot mask
    // the later stream-drop and connect-error assertions.
    let booking_bytes = booking_body_with_starts(
        ReservedProvider::OpenAi,
        "gpt-5.4",
        &current_epoch_start(now),
        5_000_000,
        10,
    );
    let booking = create_booking(
        &client,
        &proxy_url,
        "terminal-shapes-booking-key-0001",
        &booking_bytes,
    )
    .await;
    let route = "/backend-api/codex/responses";

    let stream_final_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "stream-final", "stream": true}))
            .unwrap();
    let before = service
        .get_booking(&booking.booking_id, now_ms_pub())
        .unwrap();
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-final-0001",
        &stream_final_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream")
    );
    response.bytes().await.expect("consume completed SSE body");
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-final-0001",
        &stream_final_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let expected_final = strict_api_cost_micros_at(
        "gpt-5.4",
        false,
        TokenSpend {
            input: 5,
            cache_read: 4,
            cache_creation: 0,
            cache_creation_1h: 0,
            output: 6,
        },
    )
    .unwrap()
    .unwrap()
    .0;
    assert_eq!(receipt.state, DispatchState::Final);
    assert_eq!(
        receipt.terminal_kind.as_deref(),
        Some("definitive_usage"),
        "the durable final-dispatch taxonomy is provider-terminal usage, not an HTTP status"
    );
    assert_eq!(receipt.usage_completeness.as_deref(), Some("definitive"));
    assert_eq!(receipt.final_micros, expected_final);
    assert_eq!(
        after.committed_final_micros - before.committed_final_micros,
        expected_final
    );
    assert_eq!(
        before.remaining_micros - after.remaining_micros,
        expected_final
    );
    assert_eq!(
        after.provisional_consumed_micros,
        before.provisional_consumed_micros
    );
    assert_eq!(after.starts_consumed, before.starts_consumed + 1);
    assert_eq!(after.active_dispatches, 0);

    let rate_limit_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "rate-limit"})).unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-rate-limit-0002",
        &rate_limit_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("3")
    );
    let rejection = response.text().await.unwrap();
    assert!(rejection.contains(ErrorCode::ProviderRateLimited.as_str()));
    assert!(!rejection.contains(PROVIDER_REJECTION_SECRET));
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-rate-limit-0002",
        &rate_limit_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_429", "non_success");

    let trickling_rate_limit_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "rate-limit-trickle"})).unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        post_reserved(
            &client,
            &proxy_url,
            route,
            &booking.booking_id,
            "terminal-trickling-rate-limit-0003",
            &trickling_rate_limit_body,
        ),
    )
    .await
    .expect("non-success status must settle without awaiting a trickling body");
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("4")
    );
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-trickling-rate-limit-0003",
        &trickling_rate_limit_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_429", "non_success");

    let malformed_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "malformed"})).unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-malformed-0003",
        &malformed_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _: Value = response.json().await.unwrap();
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-malformed-0003",
        &malformed_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "malformed");

    let ordinary_incomplete_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "ordinary-incomplete"})).unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-ordinary-incomplete-0004",
        &ordinary_incomplete_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _: Value = response.json().await.unwrap();
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-ordinary-incomplete-0004",
        &ordinary_incomplete_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "partial");

    let empty_completed_body = serde_json::to_vec(
        &json!({"model": "gpt-5.4", "input": "stream-empty-terminal", "stream": true}),
    )
    .unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-empty-completed-0005",
        &empty_completed_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .bytes()
        .await
        .expect("consume SSE with an empty completed terminal");
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-empty-completed-0005",
        &empty_completed_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "absent");

    let timeout_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "timeout"})).unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-timeout-0004",
        &timeout_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        ErrorCode::ProviderUnavailable.as_str()
    );
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-timeout-0004",
        &timeout_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(
        &before,
        &after,
        &receipt,
        "transport_error",
        "transport_error",
    );

    let stream_error_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "stream-error", "stream": true}))
            .unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-error-0005",
        &stream_error_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.bytes().await.is_err());
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-error-0005",
        &stream_error_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "stream_error");

    let stream_drop_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "stream-drop", "stream": true}))
            .unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let mut response = post_reserved(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-drop-0006",
        &stream_drop_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.chunk().await.unwrap().is_some());
    drop(response);
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-stream-drop-0006",
        &stream_drop_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "dropped");

    let connect_body =
        serde_json::to_vec(&json!({"model": "gpt-5.4", "input": "connect-error"})).unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);
    let response = {
        let _dead_env = EnvRestore::set(&[
            ("THROTTLE_TEST_UPSTREAM", &dead_url),
            ("THROTTLE_TEST_UPSTREAM_CODEX", &dead_url),
        ]);
        post_reserved(
            &client,
            &proxy_url,
            route,
            &booking.booking_id,
            "terminal-connect-error-0007",
            &connect_body,
        )
        .await
    };
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        ErrorCode::ProviderUnavailable.as_str()
    );
    let after = wait_for_one_terminal(&service, &booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        route,
        &booking.booking_id,
        "terminal-connect-error-0007",
        &connect_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts);
    assert_provisional_transition(
        &before,
        &after,
        &receipt,
        "transport_error",
        "transport_error",
    );

    let anthropic_booking_bytes = booking_body(
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        &current_epoch_start(now),
        5_000_000,
    );
    let anthropic_booking = create_booking(
        &client,
        &proxy_url,
        "terminal-anthropic-booking-key-0001",
        &anthropic_booking_bytes,
    )
    .await;
    let anthropic_route = "/v1/messages";

    let anthropic_final_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "anthropic-stream-final"}],
        "stream": true
    }))
    .unwrap();
    let before = service
        .get_booking(&anthropic_booking.booking_id, now_ms_pub())
        .unwrap();
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-final-0001",
        &anthropic_final_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .bytes()
        .await
        .expect("consume Anthropic message_stop stream");
    let after = wait_for_one_terminal(&service, &anthropic_booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-final-0001",
        &anthropic_final_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let expected_final = strict_api_cost_micros_at(
        "claude-sonnet-5",
        false,
        TokenSpend {
            input: 2,
            cache_read: 3,
            cache_creation: 4,
            cache_creation_1h: 0,
            output: 5,
        },
    )
    .unwrap()
    .unwrap()
    .0;
    assert_eq!(receipt.state, DispatchState::Final);
    assert_eq!(receipt.usage_completeness.as_deref(), Some("definitive"));
    assert_eq!(receipt.final_micros, expected_final);
    assert_eq!(
        after.committed_final_micros - before.committed_final_micros,
        expected_final
    );
    assert_eq!(
        before.remaining_micros - after.remaining_micros,
        expected_final
    );
    assert_eq!(after.active_dispatches, 0);

    let anthropic_done_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "anthropic-foreign-done"}],
        "stream": true
    }))
    .unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-done-0002",
        &anthropic_done_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .bytes()
        .await
        .expect("consume Anthropic stream ending in foreign DONE");
    let after = wait_for_one_terminal(&service, &anthropic_booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-done-0002",
        &anthropic_done_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "partial");

    let anthropic_foreign_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "anthropic-foreign-completed"}],
        "stream": true
    }))
    .unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-foreign-completed-0003",
        &anthropic_foreign_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .bytes()
        .await
        .expect("consume Anthropic stream ending in foreign response.completed");
    let after = wait_for_one_terminal(&service, &anthropic_booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-foreign-completed-0003",
        &anthropic_foreign_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "partial");

    let anthropic_nonstream_foreign_body = serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "messages": [{"role": "user", "content": "anthropic-nonstream-foreign"}]
    }))
    .unwrap();
    let before = after;
    let attempts = reserved_captures.len();
    let response = post_reserved(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-nonstream-foreign-0004",
        &anthropic_nonstream_foreign_body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _: Value = response
        .json()
        .await
        .expect("consume foreign non-streaming Anthropic body");
    let after = wait_for_one_terminal(&service, &anthropic_booking.booking_id, &before).await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    let receipt = replay_dispatch(
        &client,
        &proxy_url,
        anthropic_route,
        &anthropic_booking.booking_id,
        "terminal-anthropic-nonstream-foreign-0004",
        &anthropic_nonstream_foreign_body,
    )
    .await;
    assert_eq!(reserved_captures.len(), attempts + 1);
    assert_provisional_transition(&before, &after, &receipt, "http_200", "partial");

    assert_eq!(legacy_captures.len(), 0);
    assert!(service.conservation_audit().unwrap().ok);
    proxy_server.stop().await;
    reserved_server.stop().await;
    legacy_server.stop().await;
}
