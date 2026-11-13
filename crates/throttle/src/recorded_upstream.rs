//! Loopback-only upstream double for Throttle runtime measurements.
//!
//! Public script types contain fixture identity and timing metadata. They do
//! not contain credentials, prompts, or response bodies. The server materializes
//! fixture bytes only while it writes a response.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream::Stream;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// The upstream wire that a script serves.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Wire {
    /// Anthropic Messages at `/v1/messages`.
    AnthropicMessages,
    /// OpenAI Responses at `/v1/responses`.
    OpenAiResponses,
    /// OpenAI-compatible chat completions at `/v1/chat/completions`.
    OpenAiChat,
}

impl Wire {
    /// Returns the request path for this wire.
    pub const fn path(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "/v1/messages",
            Self::OpenAiResponses => "/v1/responses",
            Self::OpenAiChat => "/v1/chat/completions",
        }
    }
}

/// The response encoding used by a fixture.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OutputMode {
    /// Server-sent events, split at the recorded event boundaries.
    Sse,
    /// One JSON response frame.
    Json,
}

impl OutputMode {
    const fn content_type(self) -> &'static str {
        match self {
            Self::Sse => "text/event-stream",
            Self::Json => "application/json",
        }
    }
}

/// The scripted terminal status.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ScriptStatus {
    /// Return a successful fixture.
    Ok,
    /// Return a rate-limit response with a retry time.
    TooManyRequests,
    /// Return an Anthropic-style overload response with a retry time.
    Overloaded,
}

impl ScriptStatus {
    fn status_code(self) -> StatusCode {
        match self {
            Self::Ok => StatusCode::OK,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::Overloaded => StatusCode::from_u16(529).expect("529 is valid"),
        }
    }
}

/// Timing and stream-cut controls for one script.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Timing {
    first_byte_delay_ms: u64,
    inter_chunk_delay_ms: u64,
    stall_after_chunks: Option<usize>,
    stall_ms: u64,
    cut_after_chunks: Option<usize>,
}

impl Timing {
    /// Creates timing with no delay, stall, or cut.
    pub const fn immediate() -> Self {
        Self {
            first_byte_delay_ms: 0,
            inter_chunk_delay_ms: 0,
            stall_after_chunks: None,
            stall_ms: 0,
            cut_after_chunks: None,
        }
    }

    /// Sets the delay before the first response byte.
    pub const fn with_first_byte_delay_ms(mut self, delay_ms: u64) -> Self {
        self.first_byte_delay_ms = delay_ms;
        self
    }

    /// Sets the delay between response chunks.
    pub const fn with_inter_chunk_delay_ms(mut self, delay_ms: u64) -> Self {
        self.inter_chunk_delay_ms = delay_ms;
        self
    }

    /// Stalls once after `chunk` chunks for `stall_ms` milliseconds.
    pub const fn with_stall_after_chunks(mut self, chunk: usize, stall_ms: u64) -> Self {
        self.stall_after_chunks = Some(chunk);
        self.stall_ms = stall_ms;
        self
    }

    /// Cuts the stream after `chunk` chunks.
    pub const fn with_cut_after_chunks(mut self, chunk: usize) -> Self {
        self.cut_after_chunks = Some(chunk);
        self
    }
}

/// A response script. It stores fixture identity and controls, never body
/// bytes or request content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Script {
    wire: Wire,
    mode: OutputMode,
    status: ScriptStatus,
    timing: Timing,
    thinking: bool,
}

impl Script {
    /// Creates the recorded Anthropic Messages SSE script.
    pub const fn anthropic_messages() -> Self {
        Self {
            wire: Wire::AnthropicMessages,
            mode: OutputMode::Sse,
            status: ScriptStatus::Ok,
            timing: Timing::immediate(),
            thinking: false,
        }
    }

    /// The synthetic thinking corpus for the one-machine custody proof.
    pub const fn anthropic_thinking() -> Self {
        Self {
            thinking: true,
            ..Self::anthropic_messages()
        }
    }

    /// Creates a generated OpenAI Responses SSE script; no complete donor stream exists.
    pub const fn openai_responses() -> Self {
        Self {
            wire: Wire::OpenAiResponses,
            mode: OutputMode::Sse,
            status: ScriptStatus::Ok,
            timing: Timing::immediate(),
            thinking: false,
        }
    }

    /// Creates the recorded OpenAI-compatible chat SSE script.
    pub const fn openai_chat() -> Self {
        Self {
            wire: Wire::OpenAiChat,
            mode: OutputMode::Sse,
            status: ScriptStatus::Ok,
            timing: Timing::immediate(),
            thinking: false,
        }
    }

    /// Selects one JSON frame for the script's wire.
    pub const fn json(mut self) -> Self {
        self.mode = OutputMode::Json;
        self
    }

    /// Selects a scripted terminal status.
    pub const fn with_status(mut self, status: ScriptStatus) -> Self {
        self.status = status;
        self
    }

    /// Applies timing and stream controls.
    pub const fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// Returns the wire served by this script.
    pub const fn wire(self) -> Wire {
        self.wire
    }

    /// Returns the output mode used by this script.
    pub const fn mode(self) -> OutputMode {
        self.mode
    }
}

/// One account's request limit. The identifier is a fixture label, never a
/// credential or a provider account secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountLimit {
    id: String,
    max_requests: u32,
    window_ms: u64,
    retry_after_ms: u64,
}

impl AccountLimit {
    /// Creates a bounded account window.
    pub fn new(
        id: impl Into<String>,
        max_requests: u32,
        window_ms: u64,
        retry_after_ms: u64,
    ) -> Self {
        let id = id.into();
        assert!(!id.is_empty(), "an account fixture label is required");
        assert!(max_requests > 0, "the account limit must be positive");
        assert!(window_ms > 0, "the account window must be positive");
        assert!(retry_after_ms > 0, "the retry time must be positive");
        Self {
            id,
            max_requests,
            window_ms,
            retry_after_ms,
        }
    }

    /// Returns the fixture label.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the maximum requests in one window.
    pub const fn max_requests(&self) -> u32 {
        self.max_requests
    }

    /// Returns the window length in milliseconds.
    pub const fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// Returns the retry time in milliseconds.
    pub const fn retry_after_ms(&self) -> u64 {
        self.retry_after_ms
    }
}

/// A monotonic value supplied by the caller of the owner core.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Tick(u64);

impl Tick {
    /// Creates a tick from elapsed milliseconds supplied by the caller.
    pub const fn from_millis(value: u64) -> Self {
        Self(value)
    }

    /// Returns the elapsed milliseconds represented by this tick.
    pub const fn as_millis(self) -> u64 {
        self.0
    }
}

/// The owner-core result for one account admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDecision {
    /// The request may use the account and `remaining` requests stay in its window.
    Allowed { remaining: u32 },
    /// The request must wait for the supplied retry duration.
    Limited { retry_after_ms: u64 },
}

#[derive(Clone, Debug)]
struct AccountWindow {
    limit: AccountLimit,
    started_at: Tick,
    used: u32,
}

/// Pure account-limit owner state. It has no async code, I/O, or clock access;
/// callers provide each [`Tick`] explicitly.
#[derive(Clone, Debug)]
pub struct Admission {
    accounts: BTreeMap<String, AccountWindow>,
}

impl Admission {
    /// Builds owner state and rejects duplicate account labels.
    pub fn new(
        limits: impl IntoIterator<Item = AccountLimit>,
        now: Tick,
    ) -> Result<Self, AddressError> {
        let mut accounts = BTreeMap::new();
        for limit in limits {
            if accounts
                .insert(
                    limit.id.clone(),
                    AccountWindow {
                        limit,
                        started_at: now,
                        used: 0,
                    },
                )
                .is_some()
            {
                return Err(AddressError::DuplicateAccount);
            }
        }
        Ok(Self { accounts })
    }

    /// Applies one request to the account window at the caller's tick.
    pub fn admit(&mut self, account: &str, now: Tick) -> AdmissionDecision {
        let Some(window) = self.accounts.get_mut(account) else {
            return AdmissionDecision::Limited {
                retry_after_ms: 1_000,
            };
        };
        if now
            .as_millis()
            .saturating_sub(window.started_at.as_millis())
            >= window.limit.window_ms
        {
            window.started_at = now;
            window.used = 0;
        }
        if window.used >= window.limit.max_requests {
            return AdmissionDecision::Limited {
                retry_after_ms: window.limit.retry_after_ms,
            };
        }
        window.used += 1;
        AdmissionDecision::Allowed {
            remaining: window.limit.max_requests - window.used,
        }
    }

    /// Returns the sorted fixture labels known to the owner.
    pub fn account_ids(&self) -> Vec<String> {
        self.accounts.keys().cloned().collect()
    }

    /// Returns the configured limit for a fixture label.
    pub fn limit(&self, account: &str) -> Option<&AccountLimit> {
        self.accounts.get(account).map(|window| &window.limit)
    }
}

/// Address validation errors for upstream configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AddressError {
    /// The URL has no host or has an unsupported host spelling.
    InvalidHost,
    /// The host is a valid IP address but is not loopback.
    NonLoopback,
    /// Two account fixture labels are the same.
    DuplicateAccount,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost => f.write_str("upstream URL must contain a loopback IP host"),
            Self::NonLoopback => f.write_str("upstream URL must use a loopback IP host"),
            Self::DuplicateAccount => f.write_str("account fixture labels must be unique"),
        }
    }
}

impl std::error::Error for AddressError {}

/// Validates that an upstream URL names an IP loopback address.
pub fn validate_loopback_url(value: &str) -> Result<SocketAddr, AddressError> {
    let parsed = url::Url::parse(value).map_err(|_| AddressError::InvalidHost)?;
    let host = parsed.host_str().ok_or(AddressError::InvalidHost)?;
    let ip = host
        .parse::<IpAddr>()
        .map_err(|_| AddressError::InvalidHost)?;
    if !ip.is_loopback() {
        return Err(AddressError::NonLoopback);
    }
    let port = parsed
        .port_or_known_default()
        .ok_or(AddressError::InvalidHost)?;
    Ok(SocketAddr::new(ip, port))
}

/// A configured upstream server. Its state contains only routing metadata and
/// counters by default. Fixture-only proofs may enable bounded body capture.
pub struct MockUpstream {
    addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

struct ServerState {
    script: Script,
    started: Instant,
    admission: Mutex<Admission>,
    captured: Mutex<Option<Vec<Vec<u8>>>>,
}

impl MockUpstream {
    /// Starts a script on an OS-assigned port bound to IPv4 loopback only.
    pub async fn start(script: Script, limits: Vec<AccountLimit>) -> Result<Self, AddressError> {
        Self::start_inner(script, limits, false).await
    }

    /// Capture at most four synthetic request bodies, never request headers.
    /// This opt-in is for fixture-only custody proofs, not live traffic.
    pub async fn start_capturing(
        script: Script,
        limits: Vec<AccountLimit>,
    ) -> Result<Self, AddressError> {
        Self::start_inner(script, limits, true).await
    }

    async fn start_inner(
        script: Script,
        limits: Vec<AccountLimit>,
        capture: bool,
    ) -> Result<Self, AddressError> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| AddressError::InvalidHost)?;
        let addr = listener
            .local_addr()
            .map_err(|_| AddressError::InvalidHost)?;
        let admission = Admission::new(limits, Tick::from_millis(0))?;
        let state = Arc::new(ServerState {
            script,
            started: Instant::now(),
            admission: Mutex::new(admission),
            captured: Mutex::new(capture.then(Vec::new)),
        });
        let (shutdown, receiver) = oneshot::channel();
        let routed = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let router = axum::Router::new().fallback(handle).with_state(routed);
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = receiver.await;
                })
                .await;
        });
        Ok(Self {
            addr,
            state,
            shutdown: Some(shutdown),
            task: Some(task),
        })
    }

    /// Copies the bounded synthetic corpus observed at the mock.
    pub fn captured_bodies(&self) -> Vec<Vec<u8>> {
        self.state
            .captured
            .lock()
            .expect("capture lock")
            .clone()
            .unwrap_or_default()
    }

    /// Returns the loopback address on which this server listens.
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns an HTTP URL suitable for a test account configuration.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns the script's wire identity.
    pub fn wire(&self) -> Wire {
        self.state.script.wire()
    }

    /// Returns sorted account labels, never account values or credentials.
    pub fn account_ids(&self) -> Vec<String> {
        self.state
            .admission
            .lock()
            .expect("admission lock")
            .account_ids()
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn handle(State(state): State<Arc<ServerState>>, request: Request) -> Response {
    if request.uri().path() != state.script.wire.path() {
        return response(
            StatusCode::NOT_FOUND,
            OutputMode::Json,
            error_fixture("not_found"),
            Timing::immediate(),
            false,
            0,
        );
    }
    let account = request
        .headers()
        .get("x-mock-account")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("default")
        .to_owned();
    let tick = Tick::from_millis(state.started.elapsed().as_millis() as u64);
    let (decision, limit) = {
        let mut admission = state.admission.lock().expect("admission lock");
        let decision = admission.admit(&account, tick);
        let limit = admission.limit(&account).cloned();
        (decision, limit)
    };
    let (status, remaining, retry_after_ms) = match decision {
        AdmissionDecision::Allowed { remaining } => {
            (state.script.status.status_code(), remaining, None)
        }
        AdmissionDecision::Limited { retry_after_ms } => {
            (StatusCode::TOO_MANY_REQUESTS, 0, Some(retry_after_ms))
        }
    };
    let capture = state.captured.lock().expect("capture lock").is_some();
    if capture {
        let body = match axum::body::to_bytes(request.into_body(), 1024 * 1024).await {
            Ok(body) => body,
            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        };
        let mut captured = state.captured.lock().expect("capture lock");
        let bodies = captured.as_mut().expect("capture enabled");
        if bodies.len() >= 4 {
            return StatusCode::INSUFFICIENT_STORAGE.into_response();
        }
        bodies.push(body.to_vec());
    }
    let error_kind = match status {
        StatusCode::TOO_MANY_REQUESTS => Some("rate_limit"),
        status if status == StatusCode::from_u16(529).expect("529 is valid") => Some("overloaded"),
        _ => None,
    };
    let body = error_kind.map_or_else(
        || {
            if state.script.thinking {
                include_bytes!("../tests/golden/synthetic_one_machine_thinking.sse").to_vec()
            } else {
                fixture(state.script.wire(), state.script.mode())
            }
        },
        error_fixture,
    );
    let retry_after_ms = retry_after_ms
        .or_else(|| error_kind.map(|_| limit.as_ref().map_or(1_000, AccountLimit::retry_after_ms)));
    let mut response = response(
        status,
        state.script.mode(),
        body,
        state.script.timing,
        retry_after_ms.is_some(),
        retry_after_ms.unwrap_or(0),
    );
    response.headers_mut().insert(
        "x-ratelimit-limit",
        HeaderValue::from_str(
            &limit
                .as_ref()
                .map_or(0, AccountLimit::max_requests)
                .to_string(),
        )
        .expect("limit header"),
    );
    response.headers_mut().insert(
        "x-ratelimit-remaining",
        HeaderValue::from_str(&remaining.to_string()).expect("remaining header"),
    );
    response
}

fn response(
    status: StatusCode,
    mode: OutputMode,
    body: Vec<u8>,
    timing: Timing,
    retry: bool,
    retry_after_ms: u64,
) -> Response {
    let frames = split_frames(body);
    let stream = response_stream(frames, timing);
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(mode.content_type()),
    );
    if retry {
        response.headers_mut().insert(
            "retry-after",
            HeaderValue::from_str(&retry_after_seconds(retry_after_ms)).expect("retry value"),
        );
        response.headers_mut().insert(
            "x-ratelimit-reset-ms",
            HeaderValue::from_str(&retry_after_ms.to_string()).expect("reset value"),
        );
    }
    response
}

fn retry_after_seconds(value_ms: u64) -> String {
    value_ms
        .saturating_add(999)
        .saturating_div(1_000)
        .to_string()
}

fn split_frames(body: Vec<u8>) -> Vec<Bytes> {
    if !body.windows(2).any(|pair| pair == b"\n\n") {
        return vec![Bytes::from(body)];
    }
    let mut frames = Vec::new();
    let mut start = 0;
    for index in 0..body.len().saturating_sub(1) {
        if &body[index..index + 2] == b"\n\n" {
            frames.push(Bytes::copy_from_slice(&body[start..index + 2]));
            start = index + 2;
        }
    }
    if start < body.len() {
        frames.push(Bytes::copy_from_slice(&body[start..]));
    }
    frames
}

fn response_stream(
    frames: Vec<Bytes>,
    timing: Timing,
) -> impl Stream<Item = Result<Bytes, Infallible>> + Send + 'static {
    async_stream::stream! {
        if timing.first_byte_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(timing.first_byte_delay_ms)).await;
        }
        let cut = timing.cut_after_chunks.unwrap_or(frames.len());
        for (index, frame) in frames.into_iter().take(cut).enumerate() {
            if index > 0 && timing.inter_chunk_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(timing.inter_chunk_delay_ms)).await;
            }
            yield Ok(frame);
            if timing.stall_after_chunks == Some(index + 1) && timing.stall_ms > 0 {
                tokio::time::sleep(Duration::from_millis(timing.stall_ms)).await;
            }
        }
    }
}

fn error_fixture(kind: &str) -> Vec<u8> {
    match kind {
        "rate_limit" => {
            br#"{"error":{"message":"fixture rate limit","type":"rate_limit_error"}}"#.to_vec()
        }
        "overloaded" => {
            br#"{"error":{"message":"fixture overloaded","type":"overloaded_error"}}"#.to_vec()
        }
        _ => br#"{"error":{"message":"fixture route missing","type":"not_found"}}"#.to_vec(),
    }
}

fn fixture(wire: Wire, mode: OutputMode) -> Vec<u8> {
    match (wire, mode) {
        (Wire::AnthropicMessages, OutputMode::Sse) => {
            include_bytes!("../tests/golden/in_anthropic_stream.sse").to_vec()
        }
        (Wire::OpenAiResponses, OutputMode::Sse) => br#"event: response.created
data: {"response":{"id":"resp_fixture","status":"in_progress"},"type":"response.created"}

event: response.output_text.delta
data: {"delta":"ok","item_id":"item_fixture","output_index":0,"type":"response.output_text.delta"}

event: response.completed
data: {"response":{"id":"resp_fixture","model":"gpt-fixture","output":[{"content":[{"text":"ok","type":"output_text"}],"id":"item_fixture","role":"assistant","type":"message"}],"status":"completed","usage":{"input_tokens":3,"output_tokens":1}},"type":"response.completed"}

"#.to_vec(),
        (Wire::OpenAiChat, OutputMode::Sse) => {
            include_bytes!("../tests/golden/in_openai_stream.sse").to_vec()
        }
        (Wire::AnthropicMessages, OutputMode::Json) => br#"{"id":"msg_fixture","model":"claude-fixture","role":"assistant","stop_reason":"end_turn","type":"message","usage":{"input_tokens":3,"output_tokens":1}}"#.to_vec(),
        (Wire::OpenAiResponses, OutputMode::Json) => br#"{"id":"resp_fixture","model":"gpt-fixture","object":"response","output":[{"content":[{"text":"ok","type":"output_text"}],"id":"item_fixture","role":"assistant","type":"message"}],"status":"completed","usage":{"input_tokens":3,"output_tokens":1}}"#.to_vec(),
        (Wire::OpenAiChat, OutputMode::Json) => br#"{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"ok","role":"assistant"}}],"id":"chat_fixture","model":"gpt-fixture","object":"chat.completion","usage":{"completion_tokens":1,"prompt_tokens":3,"total_tokens":4}}"#.to_vec(),
    }
}

/// Maximum accepted recording size in bytes (HV-TRR-02 registry row).
pub const MAX_RECORDING_BYTES: usize = 1_048_576;
/// Maximum persisted account-record size in bytes (HV-TRR-02 registry row).
pub const MAX_ACCOUNT_RECORD_BYTES: usize = 4_096;

/// A daemon-owned replay server for one validated Anthropic Messages SSE file.
pub struct RecordedUpstream {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl RecordedUpstream {
    /// Bind a loopback listener and serve the supplied recording verbatim.
    pub async fn start(bytes: Vec<u8>) -> Result<Self, AddressError> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| AddressError::InvalidHost)?;
        let addr = listener
            .local_addr()
            .map_err(|_| AddressError::InvalidHost)?;
        let url = format!("http://{}", addr);
        let bytes = Arc::new(bytes);
        let task = tokio::spawn(async move {
            let app = axum::Router::new().fallback(move |request: Request| {
                let bytes = Arc::clone(&bytes);
                async move {
                    if request.uri().path() != Wire::AnthropicMessages.path() {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from(error_fixture("not_found")))
                            .expect("recorded 404");
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(bytes.as_ref().clone()))
                        .expect("recorded response")
                }
            });
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { url, task })
    }

    /// The loopback URL to use as an account's `upstream_url`.
    pub fn url(&self) -> String {
        self.url.clone()
    }
}

impl Drop for RecordedUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Validate the canonical Anthropic Messages SSE golden shape.
pub fn validate_anthropic_sse(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_RECORDING_BYTES {
        return Err("recording_invalid");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "recording_invalid")?;
    let mut events = Vec::new();
    let mut saw_done = false;
    for block in text.split("\n\n") {
        let block = block.trim();
        if block.is_empty() {
            continue;
        }
        let mut event = None;
        let mut data = None;
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("event: ") {
                event = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("data: ") {
                data = Some(value.trim());
            }
        }
        let Some(data) = data else {
            return Err("recording_invalid");
        };
        if data == "[DONE]" {
            saw_done = true;
            continue;
        }
        let Some(event) = event else {
            return Err("recording_invalid");
        };
        let value: serde_json::Value =
            serde_json::from_str(data).map_err(|_| "recording_invalid")?;
        if value.get("type").and_then(serde_json::Value::as_str) != Some(event) {
            return Err("recording_invalid");
        }
        events.push(event);
    }
    if saw_done
        && events.first() == Some(&"message_start")
        && events.last() == Some(&"message_stop")
    {
        Ok(())
    } else {
        Err("recording_invalid")
    }
}
