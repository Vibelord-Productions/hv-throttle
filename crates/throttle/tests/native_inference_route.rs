//! hv.inference/1 end to end (BEY-7522 wave 1 PR 3): the daemon's native
//! route served on a local socket through the real pool app, against a mock
//! Anthropic upstream that streams a recorded-shape Claude exchange with a
//! thinking block and its signature.
//!
//! Proven here: a thinking block round-trips by reference and is forwarded
//! byte-identical to what custody stored; an unavailable block in the open
//! turn refuses the whole request before any upstream byte, with a
//! lineage-bearing `refused` row and no usage fact; in a closed turn the part
//! is forwarded without, disposition `refused`; a request with no custody
//! session gets no block reference; the serve loop's strips (simple-model
//! betas, 1M, fast mode, the 1M self-heal) all reach the receipt; the
//! outcome reports each attempt's cost basis (subscription quota movement,
//! allocated fee unknown); the route never answers on a TCP listener.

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
    CostBasisKind, InferenceError, InferenceEvent, InferenceOutcome, InferenceRefusal,
    InferenceRequest, Part, PromptMessage, PromptRole, QuotaWindow, ReasoningDisposition,
    ReasoningOrigin, StripReason,
};
use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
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
        self.captured.lock().unwrap().push(Captured {
            beta: beta.clone(),
            body,
        });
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

fn config(upstream_url: String) -> Config {
    Config {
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
    }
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
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_daemon() -> Daemon {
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
        config(url),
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
    Daemon {
        _scratch: scratch,
        socket,
        state,
        sink,
        upstream,
        custody,
        shutdown,
        app,
    }
}

// ---------------------------------------------------------------------------
// The client side: HTTP/1.1 over the socket, by hand
// ---------------------------------------------------------------------------

struct Reply {
    status: u16,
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
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let rest = &raw[split + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    Reply { status, body }
}

fn events(reply: &Reply) -> Vec<InferenceEvent> {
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

fn text(role: PromptRole, body: &str) -> PromptMessage {
    PromptMessage::from_text(role, Content::new(body).unwrap())
}

fn message(role: PromptRole, parts: Vec<Part>) -> PromptMessage {
    PromptMessage::new(role, BoundedVec::new(parts).unwrap()).unwrap()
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
    request.catalog_revision = throttle::native_inference::catalog::served_revision();
    request
}

fn encode(request: &InferenceRequest) -> Vec<u8> {
    serde_json::to_vec(request).unwrap()
}

/// The first turn: a thinking budget, one user message. Returns its events.
async fn first_turn(daemon: &Daemon, session: Option<&str>) -> Vec<InferenceEvent> {
    let mut first = request(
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
    events(&reply)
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
    let second = completed(&events(&reply));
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
        .find(|movement| movement.window == QuotaWindow::FiveHour)
        .copied()
        .expect("a five-hour movement");
    assert_eq!(
        (movement.before_ppm, movement.after_ppm),
        (100_000, 120_000)
    );

    // Another principal's session cannot replay it: same answer as a block
    // that does not exist.
    let other_session = request(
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
    let outcome = completed(&events(&reply));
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
async fn the_serve_loops_strips_reach_the_receipt() {
    let daemon = start_daemon().await;
    // Haiku is a simple model: the thinking beta and the 1M beta are
    // withheld, and Haiku takes no fast mode.
    let mut haiku = request(
        ModelRef {
            pool: name("claude"),
            model: name("claude-haiku-4-5"),
            effort: None,
        },
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    haiku.controls.betas = BoundedVec::new(vec![
        name("interleaved-thinking-2025-05-14"),
        name("context-1m-2025-08-07"),
        name("fast-mode-2026-02-01"),
        name("oauth-2025-04-20"),
    ])
    .unwrap();
    let reply = infer(&daemon.socket, &encode(&haiku)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let outcome = completed(&events(&reply));
    let policies: Vec<&str> = outcome
        .controls
        .stripped
        .iter()
        .map(|entry| entry.policy.as_str())
        .collect();
    for policy in [
        "proxy.simple_model_betas",
        "proxy.long_context_beta",
        "model_caps.supports_fast",
    ] {
        assert!(
            policies.contains(&policy),
            "{policy} missing from {policies:?}"
        );
    }
    assert!(outcome
        .controls
        .stripped
        .iter()
        .all(|entry| entry.reason == StripReason::UnsupportedByModel));
    let sent = daemon.upstream.get(daemon.upstream.len() - 1);
    let beta = sent.beta.unwrap_or_default();
    assert!(
        !beta.contains("thinking") && !beta.contains("context-1m") && !beta.contains("fast-mode")
    );
    assert!(beta.contains("oauth-2025-04-20"), "{beta}");
    assert_eq!(
        outcome.route.as_ref().unwrap().stripped_betas,
        vec![
            "context-1m-2025-08-07".to_owned(),
            "fast-mode-2026-02-01".to_owned()
        ]
    );

    // The 1M self-heal on a model with a 1M window: the provider refuses
    // the beta for this account, the serve loop strips it and retries, and
    // the receipt says so.
    let mut long = request(
        sonnet(),
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    long.controls.betas = BoundedVec::new(vec![name("context-1m-2025-08-07")]).unwrap();
    let reply = infer(&daemon.socket, &encode(&long)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let outcome = completed(&events(&reply));
    assert!(
        outcome
            .controls
            .stripped
            .iter()
            .any(
                |entry| entry.policy.as_str() == "proxy.long_context_self_heal"
                    && entry.item.as_ref().map(Name::as_str) == Some("context-1m-2025-08-07")
            ),
        "{:?}",
        outcome.controls.stripped
    );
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
