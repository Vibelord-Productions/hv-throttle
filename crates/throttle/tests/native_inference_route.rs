//! hv.inference/1 end to end (BEY-7522 wave 1 PR 3): the daemon's native
//! route served on a local socket through the real pool app, against a mock
//! Anthropic upstream that streams a recorded-shape Claude exchange with a
//! thinking block and its signature, with the catalogue PR 2b projects from
//! declared models.
//!
//! Proven here: the catalogue document is served on the socket and its
//! revision gates a request that sets a control; a thinking block
//! round-trips by reference and is forwarded byte-identical to what custody
//! stored; an unavailable block in the open turn refuses the whole request
//! before any upstream byte, with a lineage-bearing `refused` row and no
//! usage fact; in a closed turn the part is forwarded without, disposition
//! `refused`; a request with no custody session gets no block reference; a
//! control a cited cell rejects is refused before dispatch, an uncited one
//! (the betas, the 1M beta included) is stripped `catalogue_unknown` and
//! never sent, and the serve loop's fast-mode self-heal reaches the receipt;
//! the outcome reports each attempt's cost basis (subscription quota
//! movement, allocated fee unknown); a caller that hangs up before the
//! response head releases every admission and concurrency slot and leaves
//! one `interrupted` row and no usage fact; after the head a provider
//! failure is one terminal `Failed` line and never a second status; a frame
//! one byte over the port's
//! `INFERENCE_REQUEST_MAX_BYTES` is refused `413 native_request_too_large`
//! before any upstream byte and one at the bound is served; the route never
//! answers on a TCP listener; a pool with no capacity answers `503`, never
//! `429`, with its `Retry-After`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use hv_contracts::ident::{BoundedVec, Content, Id, Name};
use hv_contracts::model::{Engine, ModelRef, ReasoningForm};
use hv_contracts::ports::inference::{
    CapacityCause, CapacityScope, CatalogDocument, CatalogRevision, Control, CostBasisKind,
    InferenceError, InferenceEvent, InferenceOutcome, InferenceRefusal, InferenceRequest,
    OptionScalar, Part, PromptMessage, PromptRole, Provenance, QuotaWindow, ReasoningDisposition,
    ReasoningOrigin, StripReason, INFERENCE_REQUEST_MAX_BYTES,
};
use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::model_catalog::{Modality, ModelCapabilities, ModelDeclaration, ModelLimits};
use throttle::native_inference::socket::NativeAdmission;
use throttle::native_inference::{NativePrincipal, NativeServices, MEDIA_TYPE};
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::reasoning_custody::{CustodyLimits, ReasoningCustody, FILE_NAME};
use throttle::state::StateStore;
use throttle::usage_fact::{UsageFact, UsageFactSink};
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// The mock upstream
// ---------------------------------------------------------------------------

/// The stored, canonical form of the exchange's thinking block (the SSE tap
/// writes it with sorted keys).
const STORED_BLOCK: &str =
    r#"{"signature":"EqQBCkYI","thinking":"Plan the listing.","type":"thinking"}"#;

/// A recorded-shape Claude exchange: thinking with its signature, text, a
/// tool call, usage and stop.
const EXCHANGE: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Plan the listing.\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"EqQBCkYI\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Listing.\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"shell\",\"input\":{}}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":2}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":42}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

/// A user text that makes the mock provider hold the call before its head.
const HOLD_BEFORE_HEAD: &str = "hold the call before the head";
/// A user text that makes the mock provider fail after it streamed content.
const FAIL_MID_STREAM: &str = "fail the call mid-stream";

/// A provider stream that answers `200`, streams content, then fails.
const MID_STREAM_FAILURE: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_02\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Partial.\"}}\n\n",
    "event: error\n",
    "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
);

#[derive(Clone)]
struct Captured {
    beta: Option<String>,
    body: Bytes,
}

#[derive(Clone, Default)]
struct Upstream {
    captured: Arc<Mutex<Vec<Captured>>>,
    served: Arc<AtomicUsize>,
}

impl Upstream {
    fn len(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    fn get(&self, index: usize) -> Captured {
        self.captured.lock().unwrap()[index].clone()
    }

    async fn handle(&self, request: Request) -> Response {
        let beta = request
            .headers()
            .get("anthropic-beta")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = axum::body::to_bytes(request.into_body(), usize::MAX)
            .await
            .unwrap();
        let marked = |marker: &str| {
            body.windows(marker.len())
                .any(|window| window == marker.as_bytes())
        };
        let (hold, fail) = (marked(HOLD_BEFORE_HEAD), marked(FAIL_MID_STREAM));
        self.captured.lock().unwrap().push(Captured {
            beta: beta.clone(),
            body,
        });
        if hold {
            // Never answers: the caller hangs up while the call is pending.
            return std::future::pending::<Response>().await;
        }
        if fail {
            return Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::from(MID_STREAM_FAILURE))
                .unwrap();
        }
        // The 1M self-heal leg: an unentitled account refuses the 1M beta.
        if beta
            .as_deref()
            .is_some_and(|beta| beta.contains("context-1m-2025-08-07"))
        {
            return Response::builder()
                .status(400)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"The long context beta is not yet available for this subscription."}}"#,
                ))
                .unwrap();
        }
        // The fast-mode leg: this account's upstream refuses `speed`.
        let body_text =
            String::from_utf8_lossy(&self.captured.lock().unwrap().last().unwrap().body)
                .into_owned();
        if body_text.contains("\"speed\":\"fast\"") {
            return Response::builder()
                .status(400)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"speed: fast mode is not available for this account."}}"#,
                ))
                .unwrap();
        }
        // Each served exchange moves the five-hour window by two points.
        let served = self.served.fetch_add(1, Ordering::SeqCst);
        let utilization = format!("{:.2}", 0.10 + 0.02 * served as f64);
        Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .header("anthropic-ratelimit-unified-5h-utilization", utilization)
            .header("anthropic-ratelimit-unified-5h-reset", "4102444800")
            .header("anthropic-ratelimit-unified-5h-status", "allowed")
            .body(axum::body::Body::from(EXCHANGE))
            .unwrap()
    }
}

async fn start_upstream(upstream: Upstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/messages",
        post(move |request: Request| {
            let upstream = upstream.clone();
            async move { upstream.handle(request).await.into_response() }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    format!("http://{address}")
}

// ---------------------------------------------------------------------------
// The daemon side
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingSink(Mutex<Vec<UsageFact>>);

impl UsageFactSink for RecordingSink {
    fn deliver(&self, fact: UsageFact) {
        self.0.lock().unwrap().push(fact);
    }
}

impl RecordingSink {
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

struct LocalPerson;

impl NativeAdmission for LocalPerson {
    fn admit(&self, _peer: std::os::fd::RawFd) -> Result<NativePrincipal, String> {
        Ok(NativePrincipal::local_person(1000))
    }
}

fn oauth_account(name: &str) -> AccountConfig {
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
            access_token: "native-route-oauth-token".into(),
            refresh_token: "native-route-refresh".into(),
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

/// A declared Claude model of the catalogue (PR 2b reads its controls from
/// the capability table; the automatic inventory is off, as in PR 2b's
/// declaration tests).
fn claude_model(id: &str, output: u64) -> ModelDeclaration {
    ModelDeclaration {
        provider_id: "anthropic".into(),
        id: id.into(),
        name: format!("Declared {id}"),
        enabled: true,
        pool: "claude".into(),
        request_model: id.into(),
        limits: ModelLimits {
            context: 200_000,
            output,
            input: None,
        },
        capabilities: ModelCapabilities {
            tools: true,
            input: vec![Modality::Text],
            output: vec![Modality::Text],
        },
    }
}

fn config(upstream_url: String) -> Config {
    let mut config = Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("acct-1")],
        config_file: PathBuf::from("/dev/null"),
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
    config.pools.model_catalog.automatic = false;
    config.pools.model_catalog.models = vec![
        claude_model("claude-sonnet-4-6", 64_000),
        claude_model("claude-haiku-4-5", 64_000),
        claude_model("claude-opus-4-8", 128_000),
    ];
    config
}

struct Daemon {
    _scratch: tempfile::TempDir,
    socket: PathBuf,
    state: StateStore,
    sink: Arc<RecordingSink>,
    upstream: Upstream,
    custody: Arc<ReasoningCustody>,
    shutdown: CancellationToken,
    app: Router,
    runtime: Arc<throttle::proxy::Runtime>,
    /// The catalogue revision, read through the socket as a client reads it.
    revision: CatalogRevision,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_daemon() -> Daemon {
    start_daemon_with(|_| {}).await
}

/// [`start_daemon`] with `tweak` applied to the daemon's configuration.
async fn start_daemon_with(tweak: impl FnOnce(&mut Config)) -> Daemon {
    let scratch = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        scratch.path().join("config"),
        scratch.path().join("data"),
    );
    let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap();
    let upstream = Upstream::default();
    let url = start_upstream(upstream.clone()).await;
    let state = StateStore::new_empty();
    let sink = Arc::new(RecordingSink::default());
    let shared: throttle::usage_fact::SharedUsageFactSink = sink.clone();
    let runtime = Arc::new(throttle::proxy::Runtime::new());
    let (app, _) = throttle::proxy::create_proxy_app_with_telemetry_and_tokens(
        {
            let mut configured = config(url);
            tweak(&mut configured);
            configured
        },
        state.clone(),
        None,
        None,
        None,
        &runtime,
        &tokens,
        Some(shared),
        None,
    )
    .unwrap();
    let custody = Arc::new(
        ReasoningCustody::open(
            &scratch.path().join("state").join(FILE_NAME),
            CustodyLimits {
                retention_ms: 604_800_000,
                max_bytes: 268_435_456,
                max_count: 100_000,
            },
        )
        .unwrap(),
    );
    let socket = scratch.path().join("run").join("hv-inferenced.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(throttle::native_inference::socket::serve(
        listener,
        app.clone(),
        Arc::new(LocalPerson),
        Arc::new(NativeServices {
            custody: Some(custody.clone()),
        }),
        shutdown.clone(),
    ));
    let document = catalog(&socket).await;
    Daemon {
        _scratch: scratch,
        socket,
        state,
        sink,
        upstream,
        custody,
        shutdown,
        app,
        runtime,
        revision: document.revision,
    }
}

/// `GET /hv.inference/1/catalog` over the socket: the catalogue document.
async fn catalog(socket: &Path) -> CatalogDocument {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: hv-inferenced\r\naccept: {MEDIA_TYPE}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains(MEDIA_TYPE), "{head}");
    let rest = &raw[split + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    serde_json::from_slice(&body).unwrap()
}

// ---------------------------------------------------------------------------
// The client side: HTTP/1.1 over the socket, by hand
// ---------------------------------------------------------------------------

struct Reply {
    status: u16,
    /// The response head, lowercased.
    head: String,
    body: Vec<u8>,
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(end) = body.windows(2).position(|pair| pair == b"\r\n") else {
            return out;
        };
        let size_text = String::from_utf8_lossy(&body[..end]);
        let size =
            usize::from_str_radix(size_text.trim().split(';').next().unwrap(), 16).unwrap_or(0);
        body = &body[end + 2..];
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

async fn infer(socket: &Path, body: &[u8]) -> Reply {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    reply_of(&raw)
}

/// [`infer`] for a frame the daemon may answer before it has read all of
/// it: the body is written from its own task, whose write errors are
/// ignored, and the reply is read until the daemon closes. The write half
/// stays open until the reply is read (no half-close).
async fn infer_frame(socket: &Path, body: Vec<u8>) -> Reply {
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let write = tokio::spawn(async move {
        let _ = writer.write_all(head.as_bytes()).await;
        let _ = writer.write_all(&body).await;
        writer
    });
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
        }
    }
    drop(write.await);
    reply_of(&raw)
}

/// The raw HTTP bytes the socket answers `body` with, read to EOF.
async fn infer_raw(socket: &Path, body: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    raw
}

fn reply_of(raw: &[u8]) -> Reply {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let rest = &raw[split + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    Reply { status, head, body }
}

fn decode_events(reply: &Reply) -> Vec<InferenceEvent> {
    reply
        .body
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_slice(line)
                .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(line)))
        })
        .collect()
}

fn completed(events: &[InferenceEvent]) -> InferenceOutcome {
    match events.last() {
        Some(InferenceEvent::Completed(outcome)) => outcome.clone(),
        other => panic!("the stream did not end with Completed: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn sonnet() -> ModelRef {
    ModelRef {
        pool: name("claude"),
        model: name("claude-sonnet-4-6"),
        effort: None,
    }
}

fn provenance(role: &PromptRole) -> Provenance {
    if *role == PromptRole::Assistant {
        Provenance::Model
    } else {
        Provenance::Human
    }
}

fn text(role: PromptRole, body: &str) -> PromptMessage {
    let provenance = provenance(&role);
    PromptMessage::from_text(role, Content::new(body).unwrap(), provenance)
}

fn message(role: PromptRole, parts: Vec<Part>) -> PromptMessage {
    let provenance = provenance(&role);
    PromptMessage::new(role, BoundedVec::new(parts).unwrap(), provenance).unwrap()
}

fn reasoning(block_ref: &str) -> Part {
    Part::Reasoning {
        form: ReasoningForm::Opaque,
        origin: ReasoningOrigin {
            served_model: sonnet(),
            family: name("claude"),
            engine: Engine::Native,
            response_id: None,
        },
        scope: None,
        block_ref: Id::new(block_ref).unwrap(),
        bytes: STORED_BLOCK.len() as u64,
    }
}

fn tool_use() -> Part {
    Part::ToolUse {
        call_id: Id::new("toolu_01").unwrap(),
        tool: name("shell"),
        arguments: Content::new(r#"{"cmd":"ls"}"#).unwrap(),
    }
}

fn tool_result() -> Part {
    Part::ToolResult {
        call_id: Id::new("toolu_01").unwrap(),
        content: Content::new("a b").unwrap(),
    }
}

fn request(
    revision: CatalogRevision,
    model: ModelRef,
    messages: Vec<PromptMessage>,
    session: Option<&str>,
) -> InferenceRequest {
    let mut request: InferenceRequest = serde_json::from_value(serde_json::json!({
        "operation_id": "018f6b1e-7c3a-7d4e-9f00-0123456789ab",
        "request_class": "main",
        "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
        "messages": [{"role": "user", "text": "go"}],
        "tools": [],
        "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
            "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
            "max_output_tokens": null, "stop": [], "tool_choice": null,
            "parallel_tool_calls": null, "response_format": null, "service_tier": null,
            "betas": [], "family_options": []},
        "catalog_revision": 0,
        "session": null
    }))
    .unwrap();
    request.model = model;
    request.messages = messages;
    request.session = session.map(|session| Id::new(session).unwrap());
    request.controls.max_output_tokens = Some(4096);
    request.catalog_revision = revision;
    request
}

fn encode(request: &InferenceRequest) -> Vec<u8> {
    serde_json::to_vec(request).unwrap()
}

/// The first turn: a thinking budget, one user message. Returns its events.
async fn first_turn(daemon: &Daemon, session: Option<&str>) -> Vec<InferenceEvent> {
    let mut first = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "list files")],
        session,
    );
    first.controls.thinking_budget = Some(2048);
    let reply = infer(&daemon.socket, &encode(&first)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    decode_events(&reply)
}

fn block_ref_of(events: &[InferenceEvent]) -> Option<Id> {
    events.iter().find_map(|event| match event {
        InferenceEvent::OpaqueReasoning { block_ref, .. } => Some(block_ref.clone()),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_thinking_block_round_trips_by_reference_byte_identical() {
    let daemon = start_daemon().await;
    let events = first_turn(&daemon, Some("rk_session_1")).await;

    // Stream order: served model, reasoning text, the block's reference the
    // moment it was stored, the answer, the tool call, then Completed.
    assert!(matches!(events[0], InferenceEvent::ServedModel(ref model) if *model == sonnet()));
    let position = |wanted: fn(&InferenceEvent) -> bool| events.iter().position(wanted).unwrap();
    let reasoning_at = position(|e| matches!(e, InferenceEvent::ReasoningDelta { .. }));
    let opaque_at = position(|e| matches!(e, InferenceEvent::OpaqueReasoning { .. }));
    let text_at = position(|e| matches!(e, InferenceEvent::TextDelta(_)));
    let tool_at = position(|e| matches!(e, InferenceEvent::ToolCall { .. }));
    assert!(reasoning_at < opaque_at && opaque_at < text_at && text_at < tool_at);
    let block_ref = block_ref_of(&events).unwrap();
    match &events[opaque_at] {
        InferenceEvent::OpaqueReasoning { bytes, .. } => {
            assert_eq!(*bytes, STORED_BLOCK.len() as u64);
        }
        other => panic!("{other:?}"),
    }
    let first = completed(&events);
    assert_eq!(first.served_model, sonnet());
    assert_eq!(first.usage.input_tokens, Some(12));
    assert_eq!(first.usage.output_tokens, Some(42));
    assert_eq!(
        first.usage.cache_write_tokens, None,
        "unreported is unknown"
    );
    assert!(first.request_id.is_some());
    // The thinking budget was forwarded and nothing was filled in.
    let sent: serde_json::Value = serde_json::from_slice(&daemon.upstream.get(0).body).unwrap();
    assert_eq!(
        sent["thinking"],
        serde_json::json!({"type": "enabled", "budget_tokens": 2048})
    );
    assert_eq!(sent["max_tokens"], 4096);
    assert!(sent.get("output_config").is_none());
    assert!(sent.get("temperature").is_none());
    assert_eq!(sent["stream"], true);
    assert_eq!(
        first.controls.forwarded.as_slice(),
        &[
            hv_contracts::ports::inference::Control::ThinkingBudget,
            hv_contracts::ports::inference::Control::MaxOutputTokens,
        ]
    );
    // First attempt: no earlier reading of the window, so no movement is
    // claimed; the allocated fee is unknown, never zero.
    let basis = first.attempts[0].cost_basis.clone().unwrap();
    assert_eq!(basis.basis, CostBasisKind::Subscription);
    assert_eq!(basis.allocated_fee, None);

    // The open turn presents the block by reference: it is replayed byte for
    // byte as custody stored it.
    let replay = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(
                PromptRole::Assistant,
                vec![reasoning(block_ref.as_str()), tool_use()],
            ),
            message(PromptRole::User, vec![tool_result()]),
        ],
        Some("rk_session_1"),
    );
    let reply = infer(&daemon.socket, &encode(&replay)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let second = completed(&decode_events(&reply));
    let forwarded = daemon.upstream.get(1).body;
    let needle = STORED_BLOCK.as_bytes();
    assert!(
        forwarded
            .windows(needle.len())
            .any(|window| window == needle),
        "the stored block is not in the forwarded body byte for byte: {}",
        String::from_utf8_lossy(&forwarded)
    );
    assert_eq!(
        second.controls.reasoning.as_slice(),
        &[ReasoningDisposition::ForwardedVerbatim {
            block_ref: block_ref.clone()
        }]
    );
    // The second attempt moved the five-hour window by the mock's two points.
    let basis = second.attempts[0].cost_basis.clone().unwrap();
    assert_eq!(basis.basis, CostBasisKind::Subscription);
    assert_eq!(basis.allocated_fee, None);
    let movement = basis
        .quota_movement
        .iter()
        .find(|movement| movement.window() == QuotaWindow::FiveHour)
        .copied()
        .expect("a five-hour movement");
    assert_eq!(
        (movement.before_ppm(), movement.after_ppm()),
        (100_000, 120_000)
    );

    // Another principal's session cannot replay it: same answer as a block
    // that does not exist.
    let other_session = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(
                PromptRole::Assistant,
                vec![reasoning(block_ref.as_str()), tool_use()],
            ),
            message(PromptRole::User, vec![tool_result()]),
        ],
        Some("rk_session_2"),
    );
    let reply = infer(&daemon.socket, &encode(&other_session)).await;
    assert_eq!(reply.status, 422);

    // Both completions left lineage rows carrying the receipt.
    let rows = daemon.state.recent_requests_snapshot();
    let with_receipt = rows
        .iter()
        .filter(|row| {
            row.lineage
                .as_ref()
                .is_some_and(|lineage| lineage.controls.is_some())
        })
        .count();
    assert!(with_receipt >= 2, "{rows:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_open_turn_refuses_and_a_closed_turn_forwards_without() {
    let daemon = start_daemon().await;
    // A served request first: the sink is live (positive control).
    first_turn(&daemon, Some("rk_session_1")).await;
    let facts_before = daemon.sink.count();
    assert!(
        facts_before >= 1,
        "the usage sink receives completed requests"
    );
    let calls_before = daemon.upstream.len();

    // Parts: 0 user text, 1 reasoning (open turn), 2 tool use, 3 tool result.
    let open = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(
                PromptRole::Assistant,
                vec![reasoning("rb_unknown"), tool_use()],
            ),
            message(PromptRole::User, vec![tool_result()]),
        ],
        Some("rk_session_1"),
    );
    let reply = infer(&daemon.socket, &encode(&open)).await;
    assert_eq!(reply.status, 422);
    let error: InferenceError = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        error,
        InferenceError::Refused {
            refusal: InferenceRefusal::ReasoningBlockUnavailable,
            control: None,
            part_index: Some(1),
        }
    );
    // Before any upstream byte, with a durable refused row and no usage fact.
    assert_eq!(daemon.upstream.len(), calls_before);
    assert_eq!(
        daemon.sink.count(),
        facts_before,
        "a refused request mints no usage fact"
    );
    let rows = daemon.state.recent_requests_snapshot();
    let refused = rows
        .iter()
        .find(|row| {
            row.lineage.as_ref().is_some_and(|lineage| {
                lineage.route == throttle::inference_outcome::RouteReason::Refused
            })
        })
        .expect("a refused row");
    assert_eq!(refused.status, 422);
    let receipt = refused.lineage.as_ref().unwrap().controls.clone().unwrap();
    assert_eq!(
        receipt.reasoning.as_slice(),
        &[ReasoningDisposition::Refused {
            block_ref: Id::new("rb_unknown").unwrap(),
            reason: InferenceRefusal::ReasoningBlockUnavailable,
        }]
    );

    // A closed turn's missing block is forwarded without.
    let closed = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(
                PromptRole::Assistant,
                vec![
                    reasoning("rb_unknown"),
                    Part::Text {
                        text: Content::new("done").unwrap(),
                    },
                ],
            ),
            text(PromptRole::User, "next"),
        ],
        Some("rk_session_1"),
    );
    let reply = infer(&daemon.socket, &encode(&closed)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let outcome = completed(&decode_events(&reply));
    assert!(matches!(
        outcome.controls.reasoning.as_slice(),
        [ReasoningDisposition::Refused {
            reason: InferenceRefusal::ReasoningBlockUnavailable,
            ..
        }]
    ));
    let forwarded: serde_json::Value =
        serde_json::from_slice(&daemon.upstream.get(daemon.upstream.len() - 1).body).unwrap();
    let assistant = &forwarded["messages"][1];
    assert_eq!(assistant["role"], "assistant");
    assert_eq!(assistant["content"].as_array().unwrap().len(), 1);
    assert_eq!(assistant["content"][0]["type"], "text");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_a_custody_session_gets_no_block_reference() {
    let daemon = start_daemon().await;
    let (count_before, _) = daemon.custody.totals().unwrap();
    let events = first_turn(&daemon, None).await;
    assert!(block_ref_of(&events).is_none(), "no session, no block_ref");
    // The readable reasoning still arrived, and the turn completed.
    assert!(events
        .iter()
        .any(|event| matches!(event, InferenceEvent::ReasoningDelta { .. })));
    completed(&events);
    assert_eq!(daemon.custody.totals().unwrap().0, count_before);
    // A reasoning part presented without a session is refused: in the open
    // turn that refuses the request.
    let open = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(PromptRole::Assistant, vec![reasoning("rb_any"), tool_use()]),
            message(PromptRole::User, vec![tool_result()]),
        ],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&open)).await;
    assert_eq!(reply.status, 422);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catalogue_is_served_and_a_stale_revision_is_refused() {
    let daemon = start_daemon().await;
    let document = catalog(&daemon.socket).await;
    assert_ne!(document.revision, CatalogRevision::default());
    let ids: Vec<&str> = document
        .models
        .iter()
        .map(|model| model.model.model.as_str())
        .collect();
    for id in ["claude-sonnet-4-6", "claude-haiku-4-5", "claude-opus-4-8"] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
    // A request that sets a control under another revision is refused
    // before any upstream byte; one that sets none is not.
    let calls_before = daemon.upstream.len();
    let mut stale = request(
        CatalogRevision(document.revision.0 ^ 1),
        sonnet(),
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    let reply = infer(&daemon.socket, &encode(&stale)).await;
    assert_eq!(reply.status, 422);
    let error: InferenceError = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        error,
        InferenceError::Refused {
            refusal: InferenceRefusal::ControlUnsupportedByModel,
            control: Some(Control::MaxOutputTokens),
            part_index: None,
        }
    );
    assert_eq!(daemon.upstream.len(), calls_before);
    stale.controls = Default::default();
    let reply = infer(&daemon.socket, &encode(&stale)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strips_reach_the_receipt_and_refusals_come_before_dispatch() {
    let daemon = start_daemon().await;
    let haiku_model = ModelRef {
        pool: name("claude"),
        model: name("claude-haiku-4-5"),
        effort: None,
    };
    // Haiku rejects effort (a cited cell): refused before dispatch.
    let calls_before = daemon.upstream.len();
    let mut effort = request(
        daemon.revision,
        haiku_model.clone(),
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    effort.controls.effort = Some(hv_contracts::ports::inference::Effort::High);
    let reply = infer(&daemon.socket, &encode(&effort)).await;
    assert_eq!(reply.status, 422);
    assert_eq!(daemon.upstream.len(), calls_before);

    // Betas are uncited in the catalogue: stripped `catalogue_unknown`
    // before dispatch and never sent, the 1M beta included.
    let mut haiku = request(
        daemon.revision,
        haiku_model,
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    haiku.controls.betas = BoundedVec::new(vec![
        name("interleaved-thinking-2025-05-14"),
        name("context-1m-2025-08-07"),
    ])
    .unwrap();
    let reply = infer(&daemon.socket, &encode(&haiku)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let outcome = completed(&decode_events(&reply));
    assert!(
        outcome
            .controls
            .stripped
            .iter()
            .any(|entry| entry.control == Control::Betas
                && entry.reason == StripReason::CatalogueUnknown),
        "{:?}",
        outcome.controls.stripped
    );
    assert!(!outcome.controls.forwarded.contains(&Control::Betas));
    let sent = daemon.upstream.get(daemon.upstream.len() - 1);
    let beta = sent.beta.unwrap_or_default();
    assert!(
        !beta.contains("interleaved-thinking") && !beta.contains("context-1m"),
        "{beta}"
    );

    // The fast-mode self-heal: Opus 4.8 declares `speed`; this account's
    // upstream refuses it, the serve loop strips it and retries, and the
    // receipt names the strip.
    let mut fast = request(
        daemon.revision,
        ModelRef {
            pool: name("claude"),
            model: name("claude-opus-4-8"),
            effort: None,
        },
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    fast.controls.family_options =
        BoundedVec::new(vec![(name("speed"), OptionScalar::Name(name("fast")))]).unwrap();
    let calls_before = daemon.upstream.len();
    let reply = infer(&daemon.socket, &encode(&fast)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let outcome = completed(&decode_events(&reply));
    assert!(outcome.controls.forwarded.contains(&Control::FamilyOptions));
    assert!(
        outcome
            .controls
            .stripped
            .iter()
            .any(|entry| entry.policy.as_str() == "proxy.speed_self_heal"
                && entry.reason == StripReason::UnsupportedByModel),
        "{:?}",
        outcome.controls.stripped
    );
    // Two upstream attempts: the refused fast one, then the healed one.
    assert_eq!(daemon.upstream.len(), calls_before + 2);
    let first = String::from_utf8_lossy(&daemon.upstream.get(calls_before).body).into_owned();
    let healed = String::from_utf8_lossy(&daemon.upstream.get(calls_before + 1).body).into_owned();
    assert!(first.contains("\"speed\":\"fast\""), "{first}");
    assert!(!healed.contains("\"speed\""), "{healed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_frame_bound_is_the_ports_and_is_judged_before_dispatch() {
    let daemon = start_daemon().await;
    let calls_before = daemon.upstream.len();
    // A valid request padded with JSON whitespace to exactly the port's
    // frame bound, and the same frame one byte longer.
    let base = encode(&request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "list files")],
        None,
    ));
    assert!(base.len() < INFERENCE_REQUEST_MAX_BYTES);
    let mut at_bound = base;
    at_bound.resize(INFERENCE_REQUEST_MAX_BYTES, b' ');
    assert_eq!(at_bound.len(), 34_604_096);
    let mut over = at_bound.clone();
    over.push(b' ');

    // One byte over: 413 native_request_too_large, before any upstream byte.
    let refused = infer_frame(&daemon.socket, over).await;
    assert_eq!(
        refused.status,
        413,
        "{}",
        String::from_utf8_lossy(&refused.body)
    );
    let error: InferenceError = serde_json::from_slice(&refused.body).unwrap();
    assert!(
        matches!(&error, InferenceError::NotAdmitted { reason } if reason.starts_with("native_request_too_large")),
        "{error:?}"
    );
    assert_eq!(
        daemon.upstream.len(),
        calls_before,
        "an oversized frame is refused before any upstream byte"
    );

    // At the bound: decoded and served.
    let served = infer_frame(&daemon.socket, at_bound).await;
    assert_eq!(
        served.status,
        200,
        "{}",
        String::from_utf8_lossy(&served.body)
    );
    completed(&decode_events(&served));
    assert_eq!(daemon.upstream.len(), calls_before + 1);
}

/// A tool's descriptor schema reaches the provider as written (BEY-7457); a tool
/// without one takes any object; schema text that is not a JSON object is
/// refused `400 native_request_invalid`, naming the tool, before any
/// upstream byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_schemas_reach_the_provider_verbatim_and_malformed_ones_never_dispatch() {
    use hv_contracts::ports::inference::ToolSpec;

    let schema = r##"{"type":"object","properties":{"path":{"type":"string"},"lines":{"type":"array","items":{"$ref":"#/$defs/range"}},"mode":{"enum":["read","write"]}},"required":["path"],"additionalProperties":false,"$defs":{"range":{"type":"object","properties":{"start":{"type":"integer","minimum":1}},"required":["start"]}}}"##;
    let tool = |name: &str, input_schema: Option<&str>| ToolSpec {
        name: name.to_owned(),
        description: format!("The {name} tool."),
        input_schema: input_schema.map(str::to_owned),
    };
    let daemon = start_daemon().await;
    let calls_before = daemon.upstream.len();
    let mut served = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "read a file")],
        None,
    );
    served.tools = vec![tool("read", Some(schema)), tool("shell", None)];
    let reply = infer(&daemon.socket, &encode(&served)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    completed(&decode_events(&reply));
    assert_eq!(daemon.upstream.len(), calls_before + 1);
    let sent: serde_json::Value =
        serde_json::from_slice(&daemon.upstream.get(calls_before).body).unwrap();
    let declared: serde_json::Value = serde_json::from_str(schema).unwrap();
    // Tools keep their order; the serve loop's wire profile may alias a
    // tool's name, never its schema.
    assert_eq!(sent["tools"][0]["input_schema"], declared);
    assert_ne!(
        sent["tools"][0]["input_schema"],
        serde_json::json!({"type": "object"}),
        "a declared schema was replaced with the permissive one"
    );
    assert_eq!(
        sent["tools"][1]["input_schema"],
        serde_json::json!({"type": "object"})
    );

    // Not JSON, and JSON that is not an object: refused before dispatch.
    for text_of_schema in ["not json", r#"[{"type":"object"}]"#, "\"object\""] {
        let calls_before = daemon.upstream.len();
        let mut refused = served.clone();
        refused.tools = vec![tool("shell", None), tool("read", Some(text_of_schema))];
        let reply = infer(&daemon.socket, &encode(&refused)).await;
        assert_eq!(
            reply.status,
            400,
            "{text_of_schema:?}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        let error: InferenceError = serde_json::from_slice(&reply.body).unwrap();
        assert!(
            matches!(&error, InferenceError::NotAdmitted { reason }
                if reason.starts_with("native_request_invalid")
                    && reason.contains("tool `read`")
                    && reason.contains("is not a JSON object")),
            "{text_of_schema:?}: {error:?}"
        );
        assert_eq!(
            daemon.upstream.len(),
            calls_before,
            "{text_of_schema:?}: a malformed tool schema reached the provider"
        );
    }
}

/// The slots a call holds: admission in flight summed over the pool's
/// accounts, the pool's concurrency permits, its admission tickets, its
/// queue, and the ingress ledger's request streams.
fn held_slots(daemon: &Daemon) -> (u32, usize, usize, usize, usize) {
    let pool = daemon
        .runtime
        .pool_occupancy("claude")
        .expect("the claude pool's resources exist once the app is built");
    let streams = daemon
        .runtime
        .ingress_snapshot()
        .map_or(0, |ingress| ingress.streams);
    (
        pool.account_in_flight.values().sum(),
        pool.pool_in_flight,
        pool.admission_outstanding,
        pool.queue_depth,
        streams,
    )
}

async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if ready() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn interrupted_rows(daemon: &Daemon) -> Vec<throttle::state::RequestLog> {
    daemon
        .state
        .recent_requests_snapshot()
        .into_iter()
        .filter(|row| {
            row.lineage.as_ref().is_some_and(|lineage| {
                lineage.route == throttle::inference_outcome::RouteReason::Interrupted
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_hanging_up_before_the_head_releases_its_slots_and_is_recorded_interrupted() {
    let daemon = start_daemon().await;
    let idle = (0, 0, 0, 0, 0);
    wait_until("an idle pool", || held_slots(&daemon) == idle).await;
    let calls_before = daemon.upstream.len();
    let facts_before = daemon.sink.count();
    let completions = |daemon: &Daemon| {
        daemon
            .state
            .recent_requests_snapshot()
            .iter()
            .filter(|row| (200..300).contains(&row.status))
            .count()
    };
    let completions_before = completions(&daemon);

    let body = encode(&request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, HOLD_BEFORE_HEAD)],
        Some("rk_session_1"),
    ));
    let mut caller = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    caller.write_all(head.as_bytes()).await.unwrap();
    caller.write_all(&body).await.unwrap();
    // Dispatched: the provider holds the call before its head, and the call
    // holds an account admission slot (positive control).
    wait_until("the provider to hold the call", || {
        daemon.upstream.len() == calls_before + 1
    })
    .await;
    let held = held_slots(&daemon);
    assert_eq!(held.0, 1, "one account admission slot is held: {held:?}");
    assert_ne!(held, idle);

    // The caller hangs up before the response head (its interrupt, or its
    // first-event timeout).
    drop(caller);
    wait_until("the interrupted row", || {
        !interrupted_rows(&daemon).is_empty()
    })
    .await;
    wait_until("every slot released", || held_slots(&daemon) == idle).await;

    // One durable row: interrupted, never completed, its cost unknown.
    let rows = interrupted_rows(&daemon);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.status, 499);
    assert_eq!(
        row.cancellation_origin,
        Some(throttle::request_timing::CancellationOrigin::Consumer)
    );
    assert_eq!(row.delivered_output_tokens, None, "unknown, never 0");
    let outcome = row.outcome.as_ref().expect("an outcome");
    assert_eq!(
        outcome.semantic_terminal,
        throttle::quota::SseSemanticTerminal::Absent,
        "never completed"
    );
    assert_eq!(
        outcome.usage_completeness,
        throttle::quota::UsageCompleteness::Dropped
    );
    assert_eq!(outcome.consumer_cancelled, Some(true));
    assert_eq!(
        outcome.effect,
        throttle::inference_outcome::EffectEvidence::Unknown
    );
    let receipt = row.lineage.as_ref().unwrap().controls.as_ref();
    assert!(receipt.is_some(), "the row carries the receipt");
    assert_eq!(
        completions(&daemon),
        completions_before,
        "no row records the call completed"
    );
    // No usage fact: the only fact is the forwarder's refusal for the
    // abandoned attempt (DEF-724), which carries no token count and no cost.
    // Unknown, never free.
    let facts: Vec<UsageFact> = daemon.sink.0.lock().unwrap()[facts_before..].to_vec();
    assert!(
        facts
            .iter()
            .all(|fact| fact.kind == throttle::usage_fact::UsageKind::Refusal),
        "no request (usage) fact is minted: {facts:?}"
    );
    for fact in &facts {
        assert_eq!((fact.input, fact.output), (None, None), "{fact:?}");
        assert_eq!(fact.settled_cost_micros, None, "{fact:?}");
        assert_eq!(fact.list_cost_micros, None, "{fact:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_the_head_a_failure_is_one_terminal_failed_line_and_never_a_second_status() {
    let daemon = start_daemon().await;
    let body = encode(&request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, FAIL_MID_STREAM)],
        None,
    ));
    let raw = infer_raw(&daemon.socket, &body).await;
    // Read to EOF: the connection closed after the stream. Exactly one head.
    let heads = raw
        .windows(9)
        .filter(|window| *window == b"HTTP/1.1 ")
        .count();
    assert_eq!(heads, 1, "{}", String::from_utf8_lossy(&raw));
    let reply = reply_of(&raw);
    assert_eq!(reply.status, 200);
    let events = decode_events(&reply);
    assert!(
        matches!(events.first(), Some(InferenceEvent::ServedModel(_))),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, InferenceEvent::TextDelta(text) if text == "Partial.")),
        "{events:?}"
    );
    // One terminal, the last line: the typed Failed.
    assert_eq!(
        events.last(),
        Some(&InferenceEvent::Failed {
            reason: "upstream_overloaded".to_owned(),
            retryable: true,
        })
    );
    let terminals = events
        .iter()
        .filter(|event| {
            matches!(
                event,
                InferenceEvent::Failed { .. }
                    | InferenceEvent::Completed(_)
                    | InferenceEvent::Interrupted
            )
        })
        .count();
    assert_eq!(terminals, 1, "{events:?}");
    assert!(reply.body.ends_with(b"\n"));
}

/// Why `reply` is not the native route's capacity answer: `503` (never
/// `429`; coordinator ruling XC-01, THR-FR-31), a `Retry-After` header, and
/// the port's `Capacity` body carrying that header in milliseconds.
fn capacity_problems(reply: &Reply) -> Vec<String> {
    let mut problems = Vec::new();
    if reply.status != 503 {
        problems.push(format!("status {} is not 503", reply.status));
    }
    let retry_after = reply
        .head
        .lines()
        .find_map(|line| line.strip_prefix("retry-after:"))
        .and_then(|value| value.trim().parse::<u64>().ok());
    if retry_after.is_none() {
        problems.push("no Retry-After".to_owned());
    }
    match serde_json::from_slice::<InferenceError>(&reply.body) {
        Ok(InferenceError::Capacity {
            cause,
            scope,
            retry_after_ms,
            ..
        }) => {
            // The route knows only that the pool has no capacity now: the
            // person's local pool (BEY-7522 PR 1b).
            if (cause, scope) != (CapacityCause::Pool, CapacityScope::Person) {
                problems.push(format!("cause {cause} scope {scope} is not pool/person"));
            }
            if retry_after_ms != retry_after.map(|seconds| seconds * 1000) {
                problems.push(format!(
                    "retry_after_ms {retry_after_ms:?} is not the header's {retry_after:?} s"
                ));
            }
        }
        other => problems.push(format!("not a Capacity body: {other:?}")),
    }
    problems
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pool_capacity_refusal_on_the_native_socket_answers_503_never_429() {
    // One admission ticket in the whole pool.
    let daemon = start_daemon_with(|config| {
        let traffic = &mut config.pools.claude.traffic_control;
        traffic.max_in_flight = 1;
        traffic.max_in_flight_per_trace = 1;
        traffic.queue_capacity = 0;
    })
    .await;
    let calls_before = daemon.upstream.len();
    // The first call takes it, and the provider holds that call.
    let held = encode(&request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, HOLD_BEFORE_HEAD)],
        None,
    ));
    let mut holder = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\n\r\n",
        held.len()
    );
    holder.write_all(head.as_bytes()).await.unwrap();
    holder.write_all(&held).await.unwrap();
    wait_until("the provider to hold the first call", || {
        daemon.upstream.len() == calls_before + 1
    })
    .await;

    // The next call finds the pool full: the serve loop's typed capacity
    // refusal, answered on the native socket as 503 with its Retry-After.
    let reply = infer(
        &daemon.socket,
        &encode(&request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, "list files")],
            None,
        )),
    )
    .await;
    assert_eq!(
        capacity_problems(&reply),
        Vec::<String>::new(),
        "{} {}",
        reply.head,
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        daemon.upstream.len(),
        calls_before + 1,
        "the refused call reached no provider"
    );
    // Twin: the same answer with the classic edge's 429 is refused here.
    let classic = Reply {
        status: 429,
        head: reply.head.replacen(" 503 ", " 429 ", 1),
        body: reply.body.clone(),
    };
    assert!(!capacity_problems(&classic).is_empty());
    drop(holder);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_native_route_never_answers_on_a_tcp_listener() {
    let daemon = start_daemon().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = daemon.app.clone();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    let body = encode(&request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    ));
    let response = reqwest::Client::new()
        .post(format!("http://{address}/hv.inference/1/infer"))
        .header("content-type", MEDIA_TYPE)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let error: InferenceError = response.json().await.unwrap();
    assert_eq!(error, InferenceError::Unreachable);
    assert_eq!(daemon.upstream.len(), 0, "nothing reached the provider");
}
