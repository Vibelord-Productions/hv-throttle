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
//! `429`, with its `Retry-After`. Every attempt is reported as an `Attempt`
//! event with its cost basis before the terminal line (BEY-7675): on a
//! call that fails mid-stream, one the provider cuts short (`Interrupted`),
//! one the provider refuses at the header stage and one whose attempt is
//! abandoned before any head (both `unknown`), and on a completed call whose
//! first attempt was refused, where `Completed` lists the same facts; a
//! sabotage twin that drops the emission turns each red. Without the
//! daemon, the facts the route builds from the serve loop's records: an
//! attempt that ended at the header stage reads `unknown`, a replaced one is
//! never served, and only the serving attempt carries the stream's counters.
//!
//! Ingress identity and one dispatch per operation (L24 A02, DUR-14, DR-20):
//! every terminal (completed, failed mid-stream, interrupted, answered
//! without a stream, refused before dispatch, a hang-up before the head)
//! leaves request-log rows carrying the call's `operation_id`, request
//! class, principal, attribution and the digest of the frame as received,
//! under the one request id the route minted; every attempt record and the
//! abandoned attempt's refusal fact are bound to that request id; an
//! identical repeat after completion is re-served from the record with zero
//! upstream calls and zero usage facts; an identical repeat while the
//! original is in flight, or after it ended with its effect unknown, is
//! refused `operation_in_custody` with no second dispatch; a conflicting
//! payload is refused `operation_conflict`; with the in-memory entry gone,
//! the durable record alone refuses the repeat, again with no model call.
//! Sabotage twins: the same frame under a fresh operation id is dispatched
//! (the upstream counter sees a second dispatch), and a row whose request
//! id the guard minted afresh is unbound.

#[cfg(feature = "test-support")]
#[path = "support/cp17_probe.rs"]
pub(crate) mod cp17_probe;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use hv_contracts::ident::{BoundedVec, Content, Id, Name};
use hv_contracts::model::{Engine, ModelRef, ReasoningForm, RequestClass, WireEnum as _};
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::{
    AttemptCostBasis, AttemptFact, AttemptOwner, Attribution, CapacityCause, CapacityClass,
    CapacityScope, CatalogDocument, CatalogRevision, Control, CostBasisKind, InferenceError,
    InferenceEvent, InferenceOutcome, InferenceRefusal, InferenceRequest, InferenceRequestRefusal,
    NativeCounters, OptionScalar, Part, PromptMessage, PromptRole, Provenance, QuotaMovement,
    QuotaMovements, QuotaWindow, ReasoningDisposition, ReasoningOrigin, RedeliveredContent,
    ReplayDisposition, StripReason, Usage, INFERENCE_REQUEST_MAX_BYTES,
};
use sha2::Digest as _;
use throttle::config::Config;
use throttle::native_inference::operations::NativeOperations;
use throttle::native_inference::{
    attempt_facts, unserved_answer, HeaderStageEnd, NativeAttempt, NativeIdentity, NativePrincipal,
    NativeRouteContext, UnservedAnswer, MEDIA_TYPE, RECONCILED_HEADER, REPLACED_BEFORE_CONTENT,
};
use throttle::reasoning_custody::ReasoningCustody;
use throttle::state::StateStore;
use throttle::usage_fact::UsageFact;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::sync::Mutex as AsyncMutex;

// ---------------------------------------------------------------------------
// The mock upstream
// ---------------------------------------------------------------------------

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
/// A user text that makes the mock provider end its stream after content,
/// without `message_stop`.
const CUT_MID_STREAM: &str = "cut the call mid-stream";
/// VIBE-3629 M2: the provider writes a tool call's input slowly; the route
/// holds the input until the block stops, so it forwards nothing meanwhile.
const QUIET_TOOL_INPUT: &str = "write a tool input slowly";
/// VIBE-3629 M2: the provider thinks with no thinking delta, only a
/// signature after a pause; the route forwards nothing meanwhile.
const QUIET_THINKING: &str = "think without showing it";
/// A user text that makes the mock provider refuse the call at the header
/// stage (a `400` the serve loop does not heal).
const REFUSE_AT_THE_HEAD: &str = "refuse the call at the head";
/// The mock provider answers the FIRST attempt that carries this text with
/// 529 (overloaded) and serves every later one: the serve loop replays the
/// call on another account.
const OVERLOADED_ONCE: &str = "the first attempt of this call is overloaded";
/// A marker for a stream with more decoded events than the configured bound.
const FLOOD_SMALL_EVENTS: &str = "flood small events past the event bound";
/// A marker for a stream whose fragments exceed the configured byte bound.
const FLOOD_MANY_FRAGMENTS: &str = "stream many fragments past the byte bound";
/// A marker for a stream whose provider body is exactly the byte bound.
const EXACT_BYTE_BOUND: &str = "stream exactly at the byte bound";
/// A marker for a stream whose provider body is one byte over the byte bound.
const BYTE_BOUND_PLUS_ONE: &str = "stream one byte over the byte bound";
/// A marker for a stream with exactly the event bound's decoded steps.
const EXACT_EVENT_BOUND: &str = "stream exactly at the event bound";
/// A marker for a stream with one decoded step over the event bound.
const EVENT_BOUND_PLUS_ONE: &str = "stream one event over the event bound";

const MIN_RETAINED_BYTES: usize = 1_048_576;
const MIN_EVENTS: usize = 256;

#[cfg(feature = "test-support")]
async fn aggregate_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<AsyncMutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| AsyncMutex::new(())).lock().await
}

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

/// A provider stream that answers `200`, streams content, then ends without
/// `message_stop`.
const MID_STREAM_CUT: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_03\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Partial.\"}}\n\n",
);

fn aggregate_flood(events: usize, text_bytes: usize) -> String {
    let text = "x".repeat(text_bytes);
    let mut stream = String::from(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{}}}\n\n",
    );
    for index in 0..events {
        stream.push_str(&format!(
            "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":{index},\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n"
        ));
        stream.push_str(&format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":{index},\"delta\":{{\"type\":\"text_delta\",\"text\":{text:?}}}}}\n\n"
        ));
        stream.push_str(&format!(
            "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{index}}}\n\n"
        ));
    }
    stream.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
    stream
}

/// Build a valid SSE body with exactly `bytes` provider bytes. The aggregate
/// byte check counts every provider byte accepted by the decoder, including
/// framing and line endings, so the text payload fills the remaining bytes.
fn exact_byte_stream(bytes: usize) -> String {
    let prefix = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"",
    );
    let suffix = concat!(
        "\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );
    assert!(bytes >= prefix.len() + suffix.len());
    format!(
        "{prefix}{}{suffix}",
        "x".repeat(bytes - prefix.len() - suffix.len())
    )
}

fn fragmented_body(stream: String) -> axum::body::Body {
    let chunks: Vec<Result<Bytes, std::convert::Infallible>> = stream
        .into_bytes()
        .chunks(97)
        .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
        .collect();
    axum::body::Body::from_stream(futures_util::stream::iter(chunks))
}

/// A provider stream that is open and quiet to the route for about 320 ms
/// (VIBE-3629 M2): a tool call's input written in eight pieces 40 ms apart,
/// or a thinking block with no delta and its signature after 320 ms. Each
/// chunk is sent after its own pause.
fn quiet_body(tool: bool) -> axum::body::Body {
    let event = |name: &str, data: &str| format!("event: {name}\ndata: {data}\n\n");
    let mut parts: Vec<(u64, String)> = vec![(
        0,
        event(
            "message_start",
            r#"{"type":"message_start","message":{"id":"msg_q1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"usage":{"input_tokens":12,"output_tokens":1}}}"#,
        ),
    )];
    if tool {
        parts.push((0, event(
            "content_block_start",
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_q1","name":"write_file","input":{}}}"#,
        )));
        let pieces = [
            "{\\\"path\\\":",
            "\\\"a.txt\\\",",
            "\\\"text\\\":",
            "\\\"one ",
            "two ",
            "three ",
            "four\\\"",
            "}",
        ];
        for piece in pieces {
            parts.push((40, event(
                "content_block_delta",
                &format!(r#"{{"type":"content_block_delta","index":0,"delta":{{"type":"input_json_delta","partial_json":"{piece}"}}}}"#),
            )));
        }
        parts.push((
            0,
            event(
                "content_block_stop",
                r#"{"type":"content_block_stop","index":0}"#,
            ),
        ));
        parts.push((0, event(
            "message_delta",
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":20}}"#,
        )));
    } else {
        parts.push((0, event(
            "content_block_start",
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}"#,
        )));
        parts.push((320, event(
            "content_block_delta",
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCkYI"}}"#,
        )));
        parts.push((
            0,
            event(
                "content_block_stop",
                r#"{"type":"content_block_stop","index":0}"#,
            ),
        ));
        parts.push((0, event(
            "content_block_start",
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
        )));
        parts.push((0, event(
            "content_block_delta",
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Done."}}"#,
        )));
        parts.push((
            0,
            event(
                "content_block_stop",
                r#"{"type":"content_block_stop","index":1}"#,
            ),
        ));
        parts.push((0, event(
            "message_delta",
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":20}}"#,
        )));
    }
    parts.push((0, event("message_stop", r#"{"type":"message_stop"}"#)));
    let stream = futures_util::StreamExt::then(
        futures_util::stream::iter(parts),
        |(pause, chunk)| async move {
            tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            Ok::<Bytes, std::convert::Infallible>(Bytes::from(chunk))
        },
    );
    axum::body::Body::from_stream(stream)
}

#[derive(Clone)]
struct Captured {
    beta: Option<String>,
    body: Bytes,
}

#[derive(Clone, Default)]
struct Upstream {
    captured: Arc<Mutex<Vec<Captured>>>,
    served: Arc<AtomicUsize>,
    durable_state: Arc<Mutex<Option<PathBuf>>>,
    rows_at_dispatch: Arc<Mutex<Vec<Vec<throttle::state::RequestLog>>>>,
    /// How many attempts carried `OVERLOADED_ONCE` so far.
    overloaded: Arc<AtomicUsize>,
}

impl Upstream {
    fn len(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    fn get(&self, index: usize) -> Captured {
        self.captured.lock().unwrap()[index].clone()
    }

    async fn handle(&self, request: Request) -> Response {
        #[cfg(feature = "test-support")]
        if let Ok(root) = std::env::var("HV_CP17_ROOT") {
            cp17_probe::observe_dispatch(Path::new(&root));
        }
        if let Some(path) = self.durable_state.lock().unwrap().clone() {
            self.rows_at_dispatch
                .lock()
                .unwrap()
                .push(committed_request_rows(&path));
        }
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
        let (hold, fail, cut, refuse) = (
            marked(HOLD_BEFORE_HEAD),
            marked(FAIL_MID_STREAM),
            marked(CUT_MID_STREAM),
            marked(REFUSE_AT_THE_HEAD),
        );
        let body_text = String::from_utf8_lossy(&body).into_owned();
        self.captured.lock().unwrap().push(Captured {
            beta: beta.clone(),
            body,
        });
        if hold {
            // Never answers: the caller hangs up while the call is pending.
            return std::future::pending::<Response>().await;
        }
        if body_text.contains(OVERLOADED_ONCE)
            && self.overloaded.fetch_add(1, Ordering::SeqCst) == 0
        {
            return Response::builder()
                .status(529)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
                ))
                .unwrap();
        }
        if refuse {
            return Response::builder()
                .status(400)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"The mock provider refuses this request."}}"#,
                ))
                .unwrap();
        }
        if body_text.contains(FLOOD_SMALL_EVENTS) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(fragmented_body(aggregate_flood(300, 1)))
                .unwrap();
        }
        if body_text.contains(FLOOD_MANY_FRAGMENTS) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(fragmented_body(aggregate_flood(10_000, 128)))
                .unwrap();
        }
        if body_text.contains(EXACT_BYTE_BOUND) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(fragmented_body(exact_byte_stream(MIN_RETAINED_BYTES)))
                .unwrap();
        }
        if body_text.contains(BYTE_BOUND_PLUS_ONE) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(fragmented_body(exact_byte_stream(MIN_RETAINED_BYTES + 1)))
                .unwrap();
        }
        if body_text.contains(EXACT_EVENT_BOUND) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(fragmented_body(aggregate_flood(MIN_EVENTS - 2, 1)))
                .unwrap();
        }
        if body_text.contains(EVENT_BOUND_PLUS_ONE) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(fragmented_body(aggregate_flood(MIN_EVENTS - 1, 1)))
                .unwrap();
        }
        if body_text.contains(QUIET_TOOL_INPUT) || body_text.contains(QUIET_THINKING) {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(quiet_body(body_text.contains(QUIET_TOOL_INPUT)))
                .unwrap();
        }
        if fail || cut {
            return self
                .window(Response::builder())
                .status(200)
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::from(if fail {
                    MID_STREAM_FAILURE
                } else {
                    MID_STREAM_CUT
                }))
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
        if body_text.contains("\"speed\":\"fast\"") {
            return Response::builder()
                .status(400)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"speed: fast mode is not available for this account."}}"#,
                ))
                .unwrap();
        }
        self.window(Response::builder())
            .status(200)
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from(EXCHANGE))
            .unwrap()
    }

    /// `builder` with the five-hour window headers: each answer that streams
    /// moves the window by two points.
    fn window(&self, builder: axum::http::response::Builder) -> axum::http::response::Builder {
        let served = self.served.fetch_add(1, Ordering::SeqCst);
        let utilization = format!("{:.2}", 0.10 + 0.02 * served as f64);
        builder
            .header("anthropic-ratelimit-unified-5h-utilization", utilization)
            .header("anthropic-ratelimit-unified-5h-reset", "4102444800")
            .header("anthropic-ratelimit-unified-5h-status", "allowed")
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

struct Daemon {
    _handle: throttle::test_support::daemon::DaemonHandle,
    socket: PathBuf,
    state: StateStore,
    sink: Arc<throttle::test_support::daemon::RecordingSink>,
    upstream: Upstream,
    custody: Arc<ReasoningCustody>,
    app: Router,
    runtime: Arc<throttle::proxy::Runtime>,
    revision: CatalogRevision,
    operations: Arc<NativeOperations>,
}

async fn start_daemon() -> Daemon {
    start_daemon_with(|_| {}).await
}

/// [`start_daemon`] with `tweak` applied to the daemon's configuration.
async fn start_daemon_with(tweak: impl FnOnce(&mut Config) + 'static) -> Daemon {
    start_daemon_full(tweak).await
}

/// [`start_daemon`] whose route keeps at most `settled_max` resolved
/// operations in memory.
async fn start_daemon_keeping(settled_max: usize) -> Daemon {
    let upstream = Upstream::default();
    let url = start_upstream(upstream.clone()).await;
    let handle = throttle::test_support::daemon::start_daemon(
        throttle::test_support::daemon::DaemonSpec::new()
            .upstream(url)
            .keeping(settled_max),
    )
    .await;
    daemon_from_handle(handle, upstream)
}

async fn start_daemon_full(tweak: impl FnOnce(&mut Config) + 'static) -> Daemon {
    start_daemon_with_store(tweak, false).await
}

async fn start_daemon_with_store(
    tweak: impl FnOnce(&mut Config) + 'static,
    durable: bool,
) -> Daemon {
    let upstream = Upstream {
        durable_state: Arc::new(Mutex::new(if durable {
            std::env::var_os("HV_CP17_ROOT")
                .map(PathBuf::from)
                .map(|root| root.join("state.json"))
        } else {
            None
        })),
        ..Upstream::default()
    };
    let url = start_upstream(upstream.clone()).await;
    let handle = throttle::test_support::daemon::start_daemon(
        throttle::test_support::daemon::DaemonSpec::new()
            .upstream(url)
            .with_config(tweak),
    )
    .await;
    let upstream = upstream;
    if durable && upstream.durable_state.lock().unwrap().is_none() {
        *upstream.durable_state.lock().unwrap() = Some(handle.hyper_home().join("state.json"));
    }
    daemon_from_handle(handle, upstream)
}

fn daemon_from_handle(
    handle: throttle::test_support::daemon::DaemonHandle,
    upstream: Upstream,
) -> Daemon {
    Daemon {
        socket: handle.inferenced_socket().to_path_buf(),
        state: handle.state().clone(),
        sink: handle.sink_handle(),
        custody: handle.custody_handle(),
        app: handle.app(),
        runtime: handle.runtime_handle(),
        revision: handle.revision(),
        operations: handle.operations_handle(),
        _handle: handle,
        upstream,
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

/// [`infer`] with the reader's own accept value (VIBE-3629 M2).
async fn infer_accepting(socket: &Path, body: &[u8], accept: &str) -> Reply {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {accept}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    reply_of(&raw)
}

/// The liveness lines of a reply's body: each line that is exactly one LF
/// (`is_liveness_line`), before the body's last line.
fn liveness_lines(reply: &Reply) -> usize {
    let lines: Vec<&[u8]> = reply.body.split(|byte| *byte == b'\n').collect();
    lines[..lines.len().saturating_sub(1)]
        .iter()
        .filter(|line| line.is_empty())
        .count()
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
        bytes: throttle::test_support::daemon::stored_thinking_block_fixture()
            .bytes
            .len() as u64,
        artefact: None,
    }
}

fn tool_use() -> Part {
    Part::ToolUse {
        call_id: Id::new("toolu_01").unwrap(),
        tool: name("shell"),
        arguments: Content::new(r#"{"cmd":"ls"}"#).unwrap(),
        artefact: None,
    }
}

fn tool_result() -> Part {
    Part::ToolResult {
        call_id: Id::new("toolu_01").unwrap(),
        content: Content::new("a b").unwrap(),
        is_error: false,
    }
}

/// A fresh UUIDv7-shaped operation id: one operation per request built
/// here, so no two calls of a test share an operation unless it says so.
fn fresh_operation() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!(
        "018f6b1e-7c3a-7d4e-9f00-{:012x}",
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

fn request(
    revision: CatalogRevision,
    model: ModelRef,
    messages: Vec<PromptMessage>,
    session: Option<&str>,
) -> InferenceRequest {
    let mut request: InferenceRequest = serde_json::from_value(serde_json::json!({
        "operation_id": fresh_operation(),
        "request_class": "main",
        "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
        "messages": [{"role": "user", "text": "go"}],
        "tools": [],
        "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
            "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
            "max_output_tokens": 4096, "stop": [], "tool_choice": null,
            "parallel_tool_calls": null, "response_format": null, "service_tier": null,
            "betas": [], "family_options": []},
        "catalog_revision": 0,
        "session": null
    }))
    .unwrap();
    request.model = model;
    request.messages = messages.try_into().unwrap();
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

// req: THR-FR-01, THR-FR-02, THR-FR-11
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
    let text_at = position(|e| matches!(e, InferenceEvent::TextDelta { .. }));
    let tool_at = position(|e| matches!(e, InferenceEvent::ToolCall { .. }));
    assert!(reasoning_at < opaque_at && opaque_at < text_at && text_at < tool_at);
    let block_ref = block_ref_of(&events).unwrap();
    match &events[opaque_at] {
        InferenceEvent::OpaqueReasoning { bytes, .. } => {
            assert_eq!(
                *bytes,
                throttle::test_support::daemon::stored_thinking_block_fixture()
                    .bytes
                    .len() as u64
            );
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
    let fixture = throttle::test_support::daemon::stored_thinking_block_fixture();
    let needle = fixture.bytes.as_slice();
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
async fn a_corrupt_held_block_refuses_before_upstream_with_its_part_index() {
    let daemon = start_daemon().await;
    let events = first_turn(&daemon, Some("rk_session_1")).await;
    let block_ref = block_ref_of(&events).expect("the first turn emits a block reference");
    daemon
        .custody
        .flip_stored_byte_for_test(block_ref.as_str(), 0)
        .expect("the test seam flips one stored byte");
    let calls_before = daemon.upstream.len();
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
    let observed: InferenceError = serde_json::from_slice(&reply.body).unwrap_or_else(|error| {
        panic!(
            "typed digest refusal was not returned: {error}: {}",
            String::from_utf8_lossy(&reply.body)
        )
    });
    assert_eq!(reply.status, 422, "observed status: {}", reply.status);
    assert_eq!(
        observed,
        InferenceError::Refused {
            refusal: InferenceRefusal::ReasoningBlockUnavailable,
            control: None,
            part_index: Some(1),
        },
        "observed refusal: {observed:?}"
    );
    assert_eq!(
        daemon.upstream.len(),
        calls_before,
        "observed upstream requests: {}",
        daemon.upstream.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_the_digest_check_reproduces_the_corrupt_forwarded_body() {
    let daemon = start_daemon().await;
    let events = first_turn(&daemon, Some("rk_session_1")).await;
    let block_ref = block_ref_of(&events).expect("the first turn emits a block reference");
    let golden = throttle::test_support::daemon::stored_thinking_block_fixture().bytes;
    daemon
        .custody
        .flip_stored_byte_for_test(block_ref.as_str(), 0)
        .expect("the test seam flips one stored byte");
    daemon.custody.set_digest_check_enabled_for_test(false);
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
    assert_eq!(reply.status, 200, "observed status: {}", reply.status);
    let forwarded = daemon.upstream.get(1).body;
    let identical = forwarded
        .windows(golden.len())
        .any(|window| window == golden.as_slice());
    assert!(
        !identical,
        "sabotage twin forwarded the uncorrupted golden bytes"
    );
    let invalid_json = serde_json::from_slice::<serde_json::Value>(&forwarded).is_err();
    assert!(
        !identical || invalid_json,
        "sabotage twin restored the golden bytes and produced valid JSON"
    );
}

// req: THR-FR-04, THR-FR-11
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

// VIBE-3561, the model service's side. A request refused for its revision
// holds nothing of its operation: the engine reads the catalogue again and
// sends the same operation once more, under the same id, with the current
// revision and the controls it set from that document. The service's own
// record then shows two rows under the one operation id, each with the
// revision its request named, and only the dispatched one holds the id.
// req: THR-FR-01, THR-FR-22
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_refused_for_its_revision_is_served_when_sent_again_under_the_current_one() {
    let daemon = start_daemon().await;
    let stale = CatalogRevision(daemon.revision.0 ^ 1);
    let mut call = request(
        stale,
        sonnet(),
        vec![text(PromptRole::User, "hi")],
        Some("rk_session_1"),
    );
    let operation = call.operation_id.as_str().to_owned();
    let calls_before = daemon.upstream.len();
    let reply = infer(&daemon.socket, &encode(&call)).await;
    let error: InferenceError = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        (reply.status, error),
        (
            422,
            InferenceError::Refused {
                refusal: InferenceRefusal::ControlUnsupportedByModel,
                control: Some(Control::MaxOutputTokens),
                part_index: None,
            }
        ),
        "CONTROL: the first request is refused for its revision"
    );
    assert_eq!(
        daemon.upstream.len(),
        calls_before,
        "CONTROL: nothing was sent for the refused request"
    );
    // The same operation again: the current revision, another output limit.
    call.catalog_revision = daemon.revision;
    call.controls.max_output_tokens = Some(2_048);
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(
        reply.status,
        200,
        "OBSERVED {} for the operation sent again under the current revision: {}; EXPECTED it \
         served: a request refused for its revision holds no operation id and no payload",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
    let _served = completed(&decode_events(&reply));
    assert_eq!(
        daemon.upstream.len(),
        calls_before + 1,
        "OBSERVED another count of provider calls; EXPECTED one, for the second request"
    );
    let rows = daemon.state.recent_requests_snapshot();
    let of_the_operation: std::collections::BTreeSet<(bool, String)> = rows
        .iter()
        .filter_map(|row| row.lineage.as_ref())
        .filter(|lineage| lineage.operation_id.as_deref() == Some(operation.as_str()))
        .map(|lineage| {
            let ingress = serde_json::to_value(lineage.ingress.as_ref().expect("an ingress"))
                .expect("the ingress as a document");
            (
                ingress["holds_operation"].as_bool().unwrap_or(false),
                ingress["catalog_revision"]
                    .as_str()
                    .unwrap_or("absent")
                    .to_owned(),
            )
        })
        .collect();
    let expected: std::collections::BTreeSet<(bool, String)> = [
        (false, stale.0.to_string()),
        (true, daemon.revision.0.to_string()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        of_the_operation, expected,
        "OBSERVED (holds its operation, the revision its request named) of the rows under the \
         one operation id; EXPECTED the refused request's row and the dispatched one, each with \
         its revision"
    );
}

// req: THR-FR-01, THR-FR-22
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
    // before any upstream byte. One that sets none is refused too, for
    // another reason and whatever its revision: it names no output limit
    // (VIBE-3433). Before that rule it was served.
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
        request_refusal_reason(&reply, InferenceRefusal::RequestInvalid),
        "request_invalid: output_limit_required",
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(daemon.upstream.len(), calls_before);
}

// req: THR-FR-11, THR-FR-22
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

/// A tool's descriptor schema reaches the provider with every member and
/// value kept (BEY-7457), member order and number text normalized; a tool
/// without one takes any object; schema text that is not a JSON object is
/// refused `400 native_request_invalid`, naming the tool, before any
/// upstream byte.
// req: THR-FR-108
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_schemas_reach_the_provider_verbatim_and_malformed_ones_never_dispatch() {
    use hv_contracts::ports::inference::ToolSpec;

    let schema = r##"{"type":"object","properties":{"path":{"type":"string"},"lines":{"type":"array","items":{"$ref":"#/$defs/range"}},"mode":{"enum":["read","write"]}},"required":["path"],"additionalProperties":false,"$defs":{"range":{"type":"object","properties":{"start":{"type":"integer","minimum":1}},"required":["start"]}}}"##;
    let tool = |name: &str, input_schema: Option<&str>| ToolSpec {
        name: Name::new(name).unwrap(),
        description: Content::new(&format!("The {name} tool.")).unwrap(),
        input_schema: input_schema
            .map(|text| hv_contracts::ports::inference::ToolInputSchema::new(text).unwrap()),
    };
    let daemon = start_daemon().await;
    let calls_before = daemon.upstream.len();
    let mut served = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "read a file")],
        None,
    );
    served.tools = vec![tool("read", Some(schema)), tool("shell", None)]
        .try_into()
        .unwrap();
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
        // Its own operation: under the served call's operation another
        // payload is an `operation_conflict` (L24 A02).
        let mut refused = under_a_fresh_operation(&served);
        refused.tools = vec![tool("shell", None), tool("read", Some(text_of_schema))]
            .try_into()
            .unwrap();
        let reply = infer(&daemon.socket, &encode(&refused)).await;
        assert_eq!(
            reply.status,
            400,
            "{text_of_schema:?}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        let error: InferenceRequestRefusal = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error.refusal, InferenceRefusal::RequestInvalid);
        assert!(
            error.detail.as_str().contains("tool `read`")
                && error.detail.as_str().contains("is not a JSON object"),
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
            .any(|event| matches!(event, InferenceEvent::TextDelta { text } if text.as_str() == "Partial.")),
        "{events:?}"
    );
    // One terminal, the last line: the typed Failed.
    assert_eq!(
        events.last(),
        Some(&InferenceEvent::Failed {
            reason: Name::new("upstream_overloaded").unwrap(),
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

/// A caller's hang-up before the head leaves one `interrupted` row that joins
/// the abandoned attempt's records by key (team wave PR 5, the run-receipt
/// join of bwllaming/hypervibe#196): its `request_id` is the serve loop's,
/// the one the attempt's refusal fact carries (`<request_id>/a<n>`), and its
/// `operation_id` is the caller's. Before this, the row minted a fresh id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hang_up_before_the_head_joins_its_attempt_records_by_request_id_and_operation_id() {
    let daemon = start_daemon().await;
    let idle = (0, 0, 0, 0, 0);
    wait_until("an idle pool", || held_slots(&daemon) == idle).await;
    let calls_before = daemon.upstream.len();
    let facts_before = daemon.sink.count();
    let request = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, HOLD_BEFORE_HEAD)],
        Some("rk_session_1"),
    );
    let operation = request.operation_id.as_str().to_owned();
    let body = encode(&request);
    let mut caller = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    caller.write_all(head.as_bytes()).await.unwrap();
    caller.write_all(&body).await.unwrap();
    wait_until("the provider to hold the call", || {
        daemon.upstream.len() == calls_before + 1
    })
    .await;
    drop(caller);
    wait_until("the interrupted row", || {
        !interrupted_rows(&daemon).is_empty()
    })
    .await;
    wait_until("the abandoned attempt's refusal fact", || {
        daemon.sink.count() > facts_before
    })
    .await;
    let rows = interrupted_rows(&daemon);
    assert_eq!(rows.len(), 1);
    let lineage = rows[0].lineage.as_ref().unwrap();
    assert_eq!(
        lineage.operation_id.as_deref(),
        Some(operation.as_str()),
        "the row carries the caller's operation id"
    );
    assert!(!lineage.request_id.is_empty());
    let facts: Vec<UsageFact> = daemon.sink.0.lock().unwrap()[facts_before..].to_vec();
    assert!(!facts.is_empty());
    for fact in &facts {
        assert!(
            fact.event_id
                .starts_with(&format!("{}/a", lineage.request_id)),
            "the attempt's record and the hang-up row share the serve loop's request id: {} vs {}",
            fact.event_id,
            lineage.request_id
        );
    }
}

// ---------------------------------------------------------------------------
// Attempt facts on the stream (BEY-7675)
// ---------------------------------------------------------------------------

fn is_terminal(event: &InferenceEvent) -> bool {
    matches!(
        event,
        InferenceEvent::Completed(_) | InferenceEvent::Failed { .. } | InferenceEvent::Interrupted
    )
}

/// The attempt facts `events` reports, in stream order.
fn attempts_of(events: &[InferenceEvent]) -> Vec<AttemptFact> {
    events
        .iter()
        .filter_map(|event| match event {
            InferenceEvent::Attempt(fact) => Some(fact.clone()),
            _ => None,
        })
        .collect()
}

/// Why `events` does not report `want` attempts, each with its cost basis,
/// before its one terminal line: the terminal is not the one last line, an
/// attempt is missing, after the terminal, out of order, not Throttle's or
/// without a cost basis, an attempt claims an allocated fee (the edge
/// computes none: unknown, never a figure), `ServedModel` is not first, or
/// `Completed` lists other facts than the stream reported.
fn attempt_report_problems(events: &[InferenceEvent], want: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let terminals: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| is_terminal(event))
        .map(|(at, _)| at)
        .collect();
    if events.is_empty() || terminals != [events.len() - 1] {
        problems.push(format!(
            "terminal lines at {terminals:?} of {}: not one, last",
            events.len()
        ));
    }
    let end = terminals.first().copied().unwrap_or(events.len());
    let reported: Vec<(usize, &AttemptFact)> = events
        .iter()
        .enumerate()
        .filter_map(|(at, event)| match event {
            InferenceEvent::Attempt(fact) => Some((at, fact)),
            _ => None,
        })
        .collect();
    if reported.len() != want {
        problems.push(format!(
            "{} attempt facts on the stream, {want} expected",
            reported.len()
        ));
    }
    let mut previous = 0;
    for (at, fact) in &reported {
        if *at > end {
            problems.push(format!(
                "attempt {} at line {at}, after the terminal at line {end}",
                fact.attempt
            ));
        }
        if fact.attempt <= previous {
            problems.push(format!(
                "attempt {} follows attempt {previous}",
                fact.attempt
            ));
        }
        previous = fact.attempt;
        if fact.owner != AttemptOwner::Throttle {
            problems.push(format!(
                "attempt {} owned by {:?}",
                fact.attempt, fact.owner
            ));
        }
        match &fact.cost_basis {
            None => problems.push(format!("attempt {} carries no cost basis", fact.attempt)),
            Some(basis) if basis.allocated_fee.is_some() => problems.push(format!(
                "attempt {} claims an allocated fee {:?}",
                fact.attempt, basis.allocated_fee
            )),
            Some(_) => {}
        }
    }
    if let Some(at) = events
        .iter()
        .position(|event| matches!(event, InferenceEvent::ServedModel(_)))
    {
        if at != 0 {
            problems.push(format!("ServedModel at line {at}, not first"));
        }
    }
    if let Some(InferenceEvent::Completed(outcome)) = events.last() {
        let streamed: Vec<AttemptFact> = reported.iter().map(|(_, fact)| (*fact).clone()).collect();
        if outcome.attempts != streamed {
            problems.push(format!(
                "Completed lists {} attempt facts that are not the {} the stream reported",
                outcome.attempts.len(),
                streamed.len()
            ));
        }
    }
    problems
}

/// The sabotage twins of a clean report: the stream without the route's
/// `Attempt` emission (as it was before BEY-7675), an attempt moved after
/// the terminal, one stripped of its cost basis, and one claiming a zero
/// fee. The detector goes red on each.
fn assert_attempt_twins_go_red(events: &[InferenceEvent], want: usize) {
    assert_eq!(
        attempt_report_problems(events, want),
        Vec::<String>::new(),
        "the control is clean: {events:#?}"
    );
    let dropped: Vec<InferenceEvent> = events
        .iter()
        .filter(|event| !matches!(event, InferenceEvent::Attempt(_)))
        .cloned()
        .collect();
    assert!(
        !attempt_report_problems(&dropped, want).is_empty(),
        "the twin without the emission stays green"
    );
    let first = events
        .iter()
        .position(|event| matches!(event, InferenceEvent::Attempt(_)))
        .expect("an attempt fact");
    let mut late = events.to_vec();
    let moved = late.remove(first);
    late.push(moved);
    assert!(
        !attempt_report_problems(&late, want).is_empty(),
        "the twin with an attempt after the terminal stays green"
    );
    let sabotages: [fn(&mut Option<AttemptCostBasis>); 2] = [
        |basis| *basis = None,
        |basis| {
            if let Some(basis) = basis.as_mut() {
                basis.allocated_fee = Some(MicroDollars(0));
            }
        },
    ];
    for sabotage in sabotages {
        let mut twin = events.to_vec();
        if let InferenceEvent::Attempt(fact) = &mut twin[first] {
            sabotage(&mut fact.cost_basis);
        }
        assert!(
            !attempt_report_problems(&twin, want).is_empty(),
            "a twin with a sabotaged cost basis stays green: {:?}",
            twin[first]
        );
    }
}

/// An attempt that was never measured: unknown, never free.
fn unknown_basis() -> AttemptCostBasis {
    AttemptCostBasis {
        basis: CostBasisKind::Unknown,
        allocated_fee: None,
        quota_movement: QuotaMovements::default(),
    }
}

/// A subscription attempt that moved the five-hour window from `before` to
/// `after` parts per million; its allocated fee is not computed at the
/// edge.
fn subscription_moved(before: u32, after: u32) -> AttemptCostBasis {
    AttemptCostBasis {
        basis: CostBasisKind::Subscription,
        allocated_fee: None,
        quota_movement: QuotaMovements::new(vec![QuotaMovement::new(
            QuotaWindow::FiveHour,
            before,
            after,
        )
        .unwrap()])
        .unwrap(),
    }
}

/// One call of `text` after a served first turn (the five-hour window then
/// reads 10%): its events.
async fn call_after_a_served_turn(daemon: &Daemon, text_body: &str) -> Vec<InferenceEvent> {
    completed(&first_turn(daemon, None).await);
    let reply = infer(
        &daemon.socket,
        &encode(&request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, text_body)],
            None,
        )),
    )
    .await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    decode_events(&reply)
}

/// The identity of a context built without the daemon: the request id the
/// header-stage helper's attempts carry.
fn test_identity() -> NativeIdentity {
    NativeIdentity {
        operation_id: "018f6b1e-7c3a-7d4e-9f00-0000000000ff".to_owned(),
        request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned(),
        request_class: "main".to_owned(),
        principal: "local:1000".to_owned(),
        organization: None,
        attribution: Attribution::default(),
        payload_digest: sha256_of(b"{}"),
        catalog_revision: String::new(),
    }
}

fn header_stage(
    ordinal: usize,
    paid: bool,
    status: Option<u16>,
    timed_out: bool,
) -> HeaderStageEnd<'static> {
    HeaderStageEnd {
        request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455",
        attempt_ordinal: ordinal,
        account: "acct-1",
        paid,
        model: "claude-sonnet-4-6",
        status,
        timed_out,
        started_ms: 1_000,
    }
}

fn stream_usage() -> Usage {
    Usage {
        input_tokens: Some(12),
        output_tokens: Some(42),
        ..Usage::default()
    }
}

/// The attempts of one call as the route holds them, each reported at its
/// header stage by the serve loop's own call (`observe_header_stage`).
fn header_stage_attempts(ends: &[HeaderStageEnd<'static>]) -> Vec<NativeAttempt> {
    let context = NativeRouteContext::new(
        hv_contracts::ports::inference::ControlsReceipt::default(),
        std::collections::HashMap::new(),
        None,
        test_identity(),
    );
    for end in ends {
        context.observe_header_stage(end, 1_500);
    }
    context.attempts()
}

// A-METERED-ATTEMPT-SENT-AND-UNANSWERED-NEVER-ANSWERS-CAPACITY (VIBE-3834,
// gap 1's road that today's engine meets): the capacity answer releases the
// operation's claim and the engine sends the same operation again. After an
// attempt on a METERED lane that was sent and never answered, that second
// send may be billed a second time. So the serve loop's 429 is then answered
// as a failed call, which the engine never sends again.
#[test]
fn a_capacity_answer_is_never_given_after_a_metered_attempt_that_was_sent_and_never_answered() {
    let exhausted = axum::http::StatusCode::TOO_MANY_REQUESTS;
    for (what, ends) in [
        (
            "an overflow attempt whose connection broke before its head",
            vec![header_stage(0, true, None, false)],
        ),
        (
            "an overflow attempt that timed out before its head",
            vec![header_stage(0, true, None, true)],
        ),
        (
            "a subscription attempt the provider refused, then an overflow attempt that broke",
            vec![
                header_stage(0, false, Some(529), false),
                header_stage(1, true, None, false),
            ],
        ),
    ] {
        let answer = unserved_answer(exhausted, &header_stage_attempts(&ends));
        assert!(
            matches!(answer, UnservedAnswer::Failed(_)),
            "OBSERVED {answer:?} for the serve loop's 429 after {what}; EXPECTED a failed call: \
             the capacity answer lets the engine send the same operation again, and the first \
             send may still be billed"
        );
    }
    // The same for an attempt the serve loop replaced before any content
    // reached the route: its head came and its body was given up.
    let mut replaced = header_stage_attempts(&[header_stage(0, true, Some(200), false)]);
    replaced[0].header_stage = None;
    replaced[0].parked = true;
    let answer = unserved_answer(exhausted, &replaced);
    assert!(
        matches!(answer, UnservedAnswer::Failed(_)),
        "OBSERVED {answer:?} for the serve loop's 429 after a replaced overflow attempt; \
         EXPECTED a failed call"
    );
    // A key billed per call is metered too, whatever its lane.
    let mut keyed = header_stage_attempts(&[header_stage(0, false, None, false)]);
    keyed[0].api_key = true;
    let answer = unserved_answer(exhausted, &keyed);
    assert!(
        matches!(answer, UnservedAnswer::Failed(_)),
        "OBSERVED {answer:?} for the serve loop's 429 after an attempt on a key billed per call \
         that broke before its head; EXPECTED a failed call"
    );
}

// The control: where no metered attempt is left unanswered, the capacity
// answer and the retry it allows stay; and every other status is a failed
// call, as before.
#[test]
fn the_capacity_answer_stays_where_no_metered_attempt_was_sent_and_never_answered() {
    let exhausted = axum::http::StatusCode::TOO_MANY_REQUESTS;
    for (what, ends) in [
        ("no attempt at all", vec![]),
        (
            "a subscription attempt whose connection broke before its head",
            vec![header_stage(0, false, None, false)],
        ),
        (
            "a subscription attempt that timed out before its head",
            vec![header_stage(0, false, None, true)],
        ),
        (
            "an overflow attempt the provider answered with a status",
            vec![header_stage(0, true, Some(529), false)],
        ),
    ] {
        assert_eq!(
            unserved_answer(exhausted, &header_stage_attempts(&ends)),
            UnservedAnswer::Capacity,
            "after {what}"
        );
    }
    let gateway = axum::http::StatusCode::BAD_GATEWAY;
    assert_eq!(
        unserved_answer(
            gateway,
            &header_stage_attempts(&[header_stage(0, true, None, false)])
        ),
        UnservedAnswer::Failed(gateway)
    );
}

/// The route context of one call whose attempts the serve loop reported at
/// their header stage; `api_key_accounts` names the accounts a key billed
/// per call serves.
fn header_stage_context(
    ends: &[HeaderStageEnd<'static>],
    api_key_accounts: &[&str],
) -> NativeRouteContext {
    let context = NativeRouteContext::new(
        hv_contracts::ports::inference::ControlsReceipt::default(),
        std::collections::HashMap::new(),
        None,
        test_identity(),
    )
    .with_api_key_accounts(
        api_key_accounts
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
    );
    for end in ends {
        context.observe_header_stage(end, 1_500);
    }
    context
}

/// The last line of the route's failed answer for `status` after the
/// attempts of `context`.
async fn failed_line(
    status: axum::http::StatusCode,
    context: &NativeRouteContext,
) -> InferenceEvent {
    let request = request(
        CatalogRevision(0),
        sonnet(),
        vec![text(PromptRole::User, "go")],
        None,
    );
    let response = throttle::native_inference::failed_response(status, &request, context);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the failed answer's body");
    let events = decode_events(&Reply {
        status: 200,
        head: String::new(),
        body: body.to_vec(),
    });
    events
        .last()
        .cloned()
        .expect("a failed answer ends with a line")
}

// THE-FAILED-LINE-AFTER-AN-UNANSWERED-METERED-CALL-SAYS-IT-MAY-STILL-BE-BILLED
// (CAD-3799, FINAL): a call that ends failed after an attempt on an account
// billed per call (the paid overflow lane, or an API key) was sent and never
// answered carries a reason word of its own, not retryable, so the engine
// prints the ruled sentence for it and nothing invites the same call again.
// The three roads of the case all end in this answer: the serve loop's "no
// capacity" turned into a failed call (502), a transport end before the head
// (502) and the request's time spent before the head (504).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_ends_failed_after_a_metered_attempt_sent_and_never_answered_has_its_own_word()
{
    let word = InferenceEvent::Failed {
        reason: Name::new("metered_attempt_unanswered").unwrap(),
        retryable: false,
    };
    let gateway = axum::http::StatusCode::BAD_GATEWAY;
    let timeout = axum::http::StatusCode::GATEWAY_TIMEOUT;
    for (what, status, ends, keyed) in [
        (
            "an overflow attempt whose connection broke before its head",
            gateway,
            vec![header_stage(0, true, None, false)],
            &[][..],
        ),
        (
            "an overflow attempt that timed out before its head",
            timeout,
            vec![header_stage(0, true, None, true)],
            &[][..],
        ),
        (
            "a subscription attempt the provider refused, then an overflow attempt that broke",
            gateway,
            vec![
                header_stage(0, false, Some(529), false),
                header_stage(1, true, None, false),
            ],
            &[][..],
        ),
        (
            "an attempt on a key billed per call whose connection broke before its head",
            gateway,
            vec![header_stage(0, false, None, false)],
            &["acct-1"][..],
        ),
        (
            "an attempt on a key billed per call that timed out before its head",
            timeout,
            vec![header_stage(0, false, None, true)],
            &["acct-1"][..],
        ),
    ] {
        assert_eq!(
            failed_line(status, &header_stage_context(&ends, keyed)).await,
            word,
            "OBSERVED the failed line after {what}; EXPECTED the case's own word, not retryable"
        );
    }
}

// The control: a call whose attempts were all on subscription accounts never
// carries the word, nor does a call whose metered attempt the provider
// answered with a status. Each keeps its status's word as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_ends_failed_with_no_metered_attempt_unanswered_keeps_its_status_word() {
    let gateway = axum::http::StatusCode::BAD_GATEWAY;
    let timeout = axum::http::StatusCode::GATEWAY_TIMEOUT;
    for (what, status, ends) in [
        ("no attempt at all", gateway, vec![]),
        (
            "a subscription attempt whose connection broke before its head",
            gateway,
            vec![header_stage(0, false, None, false)],
        ),
        (
            "a subscription attempt that timed out before its head",
            timeout,
            vec![header_stage(0, false, None, true)],
        ),
        (
            "two subscription attempts that broke before their heads",
            gateway,
            vec![
                header_stage(0, false, None, false),
                header_stage(1, false, None, false),
            ],
        ),
        (
            "an overflow attempt the provider answered with a status",
            gateway,
            vec![header_stage(0, true, Some(529), false)],
        ),
    ] {
        assert_eq!(
            failed_line(status, &header_stage_context(&ends, &[])).await,
            InferenceEvent::Failed {
                reason: Name::new(&format!("upstream_status_{}", status.as_u16())).unwrap(),
                retryable: true,
            },
            "OBSERVED the failed line after {what}; EXPECTED the status's word, as before"
        );
    }
}

/// A provider stand-in that reads the start of a request and closes its
/// connection with no response head, counting the requests it read.
fn start_closing_upstream() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(AtomicUsize::new(0));
    let counted = seen.clone();
    std::thread::spawn(move || {
        use std::io::Read as _;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let mut bytes = [0u8; 4096];
            if matches!(stream.read(&mut bytes), Ok(read) if read > 0) {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            // Dropped here: the connection ends with nothing written.
        }
    });
    (url, seen)
}

// The control through the handler itself: on a subscription account, the one
// a personal install has, an attempt whose connection breaks before its head
// still ends in the capacity answer (no other account can take the call), so
// the engine's own wait sends the call again. Nothing here is metered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_attempt_that_breaks_before_its_head_still_answers_capacity() {
    let (url, seen) = start_closing_upstream();
    let handle = throttle::test_support::daemon::start_daemon(
        throttle::test_support::daemon::DaemonSpec::new().upstream(url),
    )
    .await;
    let daemon = daemon_from_handle(handle, Upstream::default());
    let call = under_a_fresh_operation(&attributed(&daemon, "list files"));
    let reply = infer(&daemon.socket, &encode(&call)).await;
    let error = serde_json::from_slice::<InferenceError>(&reply.body);
    assert!(
        reply.status == 503 && matches!(error, Ok(InferenceError::Capacity { .. })),
        "OBSERVED status {} and {error:?} ({}); EXPECTED the capacity answer after a \
         subscription attempt that broke before its head",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "the serve loop sent the call once: its one account was tried"
    );
}

// THE HANDLER TEST WITH A STAND-IN ON THE METERED LANE (VIBE-3851; bound
// by rocket-review's read of the 0.7 row, condition 4, to the first build
// that offers a key billed per call). The daemon's one account is
// hand-written: provider `anthropic`, holding an API key, so it bills per
// call. Its attempt is sent and the connection breaks before any head: the
// call may still be billed. Through the handler the call ends with the
// Failed line of its own word, not retryable, so nothing sends it again;
// the stand-in read ONE request, and still one after a wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hand_written_key_attempt_that_breaks_before_its_head_ends_failed_and_is_sent_once() {
    let (url, seen) = start_closing_upstream();
    let handle = throttle::test_support::daemon::start_daemon(
        throttle::test_support::daemon::DaemonSpec::new()
            .upstream(url)
            .with_config(|config| {
                for account in &mut config.accounts {
                    account.credential = Some(throttle::credential::Credential::Apikey {
                        key: "planted-hand-written-key-0001".to_owned(),
                    });
                }
            }),
    )
    .await;
    let daemon = daemon_from_handle(handle, Upstream::default());
    let call = under_a_fresh_operation(&attributed(&daemon, "list files"));
    let reply = infer(&daemon.socket, &encode(&call)).await;
    let word = InferenceEvent::Failed {
        reason: Name::new("metered_attempt_unanswered").unwrap(),
        retryable: false,
    };
    let last = (reply.status == 200)
        .then(|| decode_events(&reply).last().cloned())
        .flatten();
    assert_eq!(
        last.as_ref(),
        Some(&word),
        "OBSERVED status {} ({}); EXPECTED the Failed line of a metered attempt sent and never \
         answered, not retryable, after an attempt on a hand-written account that holds an API key",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "OBSERVED the requests at the stand-in; EXPECTED one: the call was sent once and \
         nothing sent it again"
    );
}

#[test]
fn a_header_stage_attempt_reads_unknown_and_is_never_served() {
    let context = NativeRouteContext::new(
        hv_contracts::ports::inference::ControlsReceipt::default(),
        std::collections::HashMap::new(),
        None,
        test_identity(),
    );
    context.observe_header_stage(&header_stage(0, false, Some(400), false), 1_500);
    context.observe_header_stage(&header_stage(1, false, None, true), 1_500);
    context.observe_header_stage(&header_stage(2, true, None, false), 1_500);
    let facts = attempt_facts(&context.attempts(), &sonnet(), &stream_usage(), &[]);
    let unknown = unknown_basis();
    for (fact, (number, reason, class)) in facts.iter().zip([
        (1, "http_400", CapacityClass::Subscription),
        (2, "timeout", CapacityClass::Subscription),
        (3, "transport", CapacityClass::Overflow),
    ]) {
        assert_eq!(fact.attempt, number, "the forwarder's ordinal plus one");
        assert_eq!(fact.owner, AttemptOwner::Throttle);
        assert_eq!(fact.served_model, None, "{reason}");
        assert_eq!(fact.terminal_reason.as_deref(), Some(reason));
        assert_eq!(fact.capacity_class, Some(class));
        assert_eq!(fact.started_unix_ms, Some(1_000));
        assert_eq!(fact.duration_ms, Some(500));
        // Not measured: the stream's usage is never its counters, and
        // its cost is unknown, never free.
        assert_eq!(fact.counters, NativeCounters::default(), "{reason}");
        assert_eq!(fact.settled_micros, None);
        assert_eq!(fact.cost_basis.as_ref(), Some(&unknown), "{reason}");
    }
    let json = serde_json::to_value(&facts[0]).unwrap();
    assert_eq!(json["cost_basis"]["basis"], "unknown");
    assert!(json["cost_basis"]["allocated_fee"].is_null());
    assert!(json["settled_micros"].is_null());
}

#[tokio::test]
async fn only_the_serving_attempt_carries_the_stream_usage() {
    let context = Arc::new(NativeRouteContext::new(
        hv_contracts::ports::inference::ControlsReceipt::default(),
        std::collections::HashMap::from([("acct-1".to_owned(), (Some(0.10), None))]),
        None,
        test_identity(),
    ));
    let body_record = |attempt: u16, parked: bool| throttle::state::RequestLog {
        account: "acct-1".to_owned(),
        model: "claude-sonnet-4-6".to_owned(),
        status: 200,
        lineage: Some(throttle::inference_outcome::RequestLineage {
            upstream_attempt: attempt,
            parked,
            ..Default::default()
        }),
        ..Default::default()
    };
    context.observe_header_stage(&header_stage(0, false, Some(400), false), 1_500);
    context.observe(&body_record(2, true), (Some(0.11), None));
    // Neither a header-stage attempt nor a replaced one is the serving
    // record: the bounded wait runs to its end.
    let wait = std::time::Duration::from_millis(20);
    let started = tokio::time::Instant::now();
    assert_eq!(context.attempts_after(wait).await.len(), 2);
    assert!(started.elapsed() >= wait);
    context.observe(&body_record(3, false), (Some(0.12), None));
    let attempts = context
        .attempts_after(std::time::Duration::from_secs(5))
        .await;
    assert_eq!(attempts.len(), 3);
    let facts = attempt_facts(&attempts, &sonnet(), &stream_usage(), &[]);
    assert_eq!(
        facts.iter().map(|fact| fact.attempt).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    // The replaced attempt: not served, its counters unknown.
    assert_eq!(facts[1].served_model, None);
    assert_eq!(
        facts[1].terminal_reason.as_deref(),
        Some(REPLACED_BEFORE_CONTENT)
    );
    assert_eq!(facts[1].counters, NativeCounters::default());
    assert_eq!(
        facts[1].cost_basis.as_ref().map(|basis| basis.basis),
        Some(CostBasisKind::Subscription)
    );
    // The serving attempt alone carries the stream's usage.
    assert_eq!(facts[2].served_model, Some(sonnet()));
    assert_eq!(facts[2].terminal_reason, None);
    assert_eq!(facts[2].counters.input, Some(12));
    assert_eq!(facts[2].counters.output, Some(42));
    assert_eq!(
        facts[2]
            .cost_basis
            .as_ref()
            .map(|basis| basis.quota_movement.as_slice().to_vec()),
        Some(vec![QuotaMovement::new(
            QuotaWindow::FiveHour,
            100_000,
            120_000
        )
        .unwrap()])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_call_reports_its_attempt_and_cost_basis_before_the_failed_line() {
    let daemon = start_daemon().await;
    let events = call_after_a_served_turn(&daemon, FAIL_MID_STREAM).await;
    assert_eq!(
        events.last(),
        Some(&InferenceEvent::Failed {
            reason: Name::new("upstream_overloaded").unwrap(),
            retryable: true,
        })
    );
    let facts = attempts_of(&events);
    assert_eq!(facts.len(), 1, "{events:#?}");
    let fact = &facts[0];
    assert_eq!(fact.attempt, 1);
    assert_eq!(fact.served_model, Some(sonnet()));
    assert_eq!(fact.capacity_class, Some(CapacityClass::Subscription));
    // The stream's usage as far as it went; the rest unknown, never 0.
    assert_eq!(fact.counters.input, Some(12));
    assert_eq!(fact.counters.output, Some(1));
    assert_eq!(fact.counters.reasoning, None);
    assert_eq!(fact.settled_micros, None);
    // The same cost basis the completed path reports: the window moved from
    // 10% to 12%, the fee not computed at the edge.
    assert_eq!(fact.cost_basis, Some(subscription_moved(100_000, 120_000)));
    // After the content the provider streamed, before the terminal.
    let text_at = events
        .iter()
        .position(|event| matches!(event, InferenceEvent::TextDelta { text } if text.as_str() == "Partial."))
        .unwrap();
    let attempt_at = events
        .iter()
        .position(|event| matches!(event, InferenceEvent::Attempt(_)))
        .unwrap();
    assert!(text_at < attempt_at, "{events:#?}");
    assert_attempt_twins_go_red(&events, 1);
}

/// VIBE-3629 M2, red first: while the provider writes a tool call's input
/// the route forwards nothing, since the input is sent whole at the block's
/// stop. A reader that takes liveness lines (the accept parameter) hears one
/// at least every `inference.stream.liveness_ms` meanwhile, and the call
/// still completes with its tool call. Before, the route sent nothing for the
/// whole quiet span, so a reader's 30 s idle bound cut such a call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quiet_tool_input_sends_liveness_lines_to_a_reader_that_takes_them() {
    quiet_call_sends_liveness_lines(QUIET_TOOL_INPUT).await;
}

/// VIBE-3629 M2, red first: a thinking block that sends no thinking delta
/// (only its signature, after a pause) forwards nothing until it stops. A
/// reader that takes liveness lines hears them meanwhile, and the call
/// completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_thinking_block_sends_liveness_lines_to_a_reader_that_takes_them() {
    quiet_call_sends_liveness_lines(QUIET_THINKING).await;
}

async fn quiet_call_sends_liveness_lines(marker: &str) {
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.liveness_ms = 40;
    })
    .await;
    let reply = infer_accepting(
        &daemon.socket,
        &encode(&request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, marker)],
            None,
        )),
        hv_contracts::ports::inference::INFERENCE_ACCEPT_WITH_LIVENESS,
    )
    .await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let heard = liveness_lines(&reply);
    assert!(
        heard >= 2,
        "OBSERVED {heard} liveness lines over a quiet span of about 320 ms at a 40 ms bound \
         for {marker:?}; EXPECTED at least two: {}",
        String::from_utf8_lossy(&reply.body)
    );
    let events = decode_events(&reply);
    completed(&events);
}

/// VIBE-3629 M2: a reader that sent no liveness parameter (an engine of an
/// earlier build) gets no liveness line over the same quiet span: its
/// reader refuses an empty line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_did_not_ask_gets_no_liveness_line() {
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.liveness_ms = 40;
    })
    .await;
    for marker in [QUIET_TOOL_INPUT, QUIET_THINKING] {
        let reply = infer(
            &daemon.socket,
            &encode(&request(
                daemon.revision,
                sonnet(),
                vec![text(PromptRole::User, marker)],
                None,
            )),
        )
        .await;
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        assert_eq!(
            liveness_lines(&reply),
            0,
            "OBSERVED a liveness line to a reader that did not ask, for {marker:?}"
        );
        completed(&decode_events(&reply));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_call_reports_its_attempt_and_cost_basis_before_interrupted() {
    let daemon = start_daemon().await;
    let events = call_after_a_served_turn(&daemon, CUT_MID_STREAM).await;
    assert_eq!(events.last(), Some(&InferenceEvent::Interrupted));
    assert!(
        events
            .iter()
            .any(|event| matches!(event, InferenceEvent::TextDelta { text } if text.as_str() == "Partial.")),
        "{events:#?}"
    );
    let facts = attempts_of(&events);
    assert_eq!(facts.len(), 1, "{events:#?}");
    let fact = &facts[0];
    assert_eq!(fact.attempt, 1);
    assert_eq!(fact.served_model, Some(sonnet()));
    assert_eq!(fact.capacity_class, Some(CapacityClass::Subscription));
    assert_eq!(fact.counters.input, Some(12));
    assert_eq!(fact.settled_micros, None);
    assert_eq!(fact.cost_basis, Some(subscription_moved(100_000, 120_000)));
    assert_attempt_twins_go_red(&events, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_small_events_past_the_event_bound_is_refused_typed() {
    #[cfg(feature = "test-support")]
    let _aggregate_lock = aggregate_test_lock().await;
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.events_max = 256;
    })
    .await;
    let call = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, FLOOD_SMALL_EVENTS)],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(reply.status, 200);
    let events = decode_events(&reply);
    assert_eq!(
        events.last(),
        Some(&InferenceEvent::Failed {
            reason: Name::new("stream_retention_exceeded").unwrap(),
            retryable: false,
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_past_the_byte_bound_through_many_fragments_is_refused_typed() {
    #[cfg(feature = "test-support")]
    let _aggregate_lock = aggregate_test_lock().await;
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.retained_bytes_max = 1_048_576;
    })
    .await;
    let call = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, FLOOD_MANY_FRAGMENTS)],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(reply.status, 200);
    assert_eq!(
        decode_events(&reply).last(),
        Some(&InferenceEvent::Failed {
            reason: Name::new("stream_retention_exceeded").unwrap(),
            retryable: false,
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_output_mutation_is_only_a_weak_aggregate_control() {
    #[cfg(feature = "test-support")]
    let _aggregate_lock = aggregate_test_lock().await;
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.events_max = 256;
    })
    .await;
    let call = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, FLOOD_SMALL_EVENTS)],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&call)).await;
    let events = decode_events(&reply);
    assert!(matches!(
        events.last(),
        Some(InferenceEvent::Failed { reason, retryable: false })
            if reason.as_str() == "stream_retention_exceeded"
    ));
    let mut sabotaged = events;
    sabotaged.pop();
    assert!(!matches!(
        sabotaged.last(),
        Some(InferenceEvent::Failed { reason, retryable: false })
            if reason.as_str() == "stream_retention_exceeded"
    ));
}

/// The twin disables the production aggregate check itself. Both flood
/// streams then complete without the typed refusal, so the positive tests
/// depend on that production check rather than on captured output mutation.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sabotage_removing_the_aggregate_check_turns_the_flood_tests_red() {
    let _aggregate_lock = aggregate_test_lock().await;
    let _sabotage = throttle::native_inference::disable_aggregate_check_for_test();
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.retained_bytes_max = MIN_RETAINED_BYTES;
        config.pools.inference.stream.events_max = MIN_EVENTS;
    })
    .await;

    for marker in [FLOOD_SMALL_EVENTS, FLOOD_MANY_FRAGMENTS] {
        let call = request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, marker)],
            None,
        );
        let reply = infer(&daemon.socket, &encode(&call)).await;
        assert_eq!(reply.status, 200);
        let events = decode_events(&reply);
        assert!(!events.iter().any(|event| matches!(
            event,
            InferenceEvent::Failed { reason, .. } if reason.as_str() == "stream_retention_exceeded"
        )));
        assert!(
            matches!(events.last(), Some(InferenceEvent::Completed(_))),
            "{events:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legal_maximum_size_stream_passes_the_aggregate_bounds() {
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.retained_bytes_max = 1_073_741_824;
        config.pools.inference.stream.events_max = 1_048_576;
    })
    .await;
    let call = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "list files")],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(reply.status, 200);
    assert!(matches!(
        decode_events(&reply).last(),
        Some(InferenceEvent::Completed(_))
    ));
}

/// The byte check counts every provider byte accepted by the decoder,
/// including SSE framing and line endings. The event check counts decoded
/// steps retained for emission: one `ServedModel`, one step per text delta,
/// and one final stop. The smallest registered limits are 1 MiB and 256.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregate_bounds_accept_exact_minimums_and_refuse_one_over() {
    #[cfg(feature = "test-support")]
    let _aggregate_lock = aggregate_test_lock().await;
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.retained_bytes_max = MIN_RETAINED_BYTES;
        config.pools.inference.stream.events_max = MIN_EVENTS;
    })
    .await;

    let cases = [
        (EXACT_BYTE_BOUND, true),
        (BYTE_BOUND_PLUS_ONE, false),
        (EXACT_EVENT_BOUND, true),
        (EVENT_BOUND_PLUS_ONE, false),
    ];
    for (marker, should_complete) in cases {
        let call = request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, marker)],
            None,
        );
        let reply = infer(&daemon.socket, &encode(&call)).await;
        assert_eq!(reply.status, 200);
        let events = decode_events(&reply);
        if should_complete {
            assert!(
                matches!(events.last(), Some(InferenceEvent::Completed(_))),
                "{events:#?}"
            );
        } else {
            assert_eq!(
                events.last(),
                Some(&InferenceEvent::Failed {
                    reason: Name::new("stream_retention_exceeded").unwrap(),
                    retryable: false,
                })
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_aggregate_bounds_are_read_from_their_registered_keys() {
    #[cfg(feature = "test-support")]
    let _aggregate_lock = aggregate_test_lock().await;
    let daemon = start_daemon_with(|config| {
        config.pools.inference.stream.events_max = 256;
    })
    .await;
    let call = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, FLOOD_SMALL_EVENTS)],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(reply.status, 200);
    assert!(matches!(
        decode_events(&reply).last(),
        Some(InferenceEvent::Failed { reason, retryable: false })
            if reason.as_str() == "stream_retention_exceeded"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_refused_at_the_head_reports_that_attempt_with_an_unknown_cost_basis() {
    let daemon = start_daemon().await;
    let reply = infer(
        &daemon.socket,
        &encode(&request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, REFUSE_AT_THE_HEAD)],
            None,
        )),
    )
    .await;
    assert_eq!(reply.status, 200);
    let events = decode_events(&reply);
    assert_eq!(
        events.last(),
        Some(&InferenceEvent::Failed {
            reason: Name::new("upstream_status_400").unwrap(),
            retryable: false,
        })
    );
    let facts = attempts_of(&events);
    assert_eq!(facts.len(), 1, "{events:#?}");
    let fact = &facts[0];
    assert_eq!(fact.attempt, 1);
    assert_eq!(fact.served_model, None, "nothing served");
    assert_eq!(fact.terminal_reason.as_deref(), Some("http_400"));
    assert_eq!(fact.capacity_class, Some(CapacityClass::Subscription));
    assert_eq!(fact.counters, NativeCounters::default());
    assert_eq!(fact.settled_micros, None);
    assert_eq!(fact.cost_basis, Some(unknown_basis()));
    assert_attempt_twins_go_red(&events, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempt_abandoned_before_any_head_is_reported_with_an_unknown_cost_basis() {
    // The provider holds the call before its head past the request's time
    // budget: the serve loop abandons the attempt and answers 504.
    let daemon = start_daemon_with(|config| config.server.request_timeout_secs = 1).await;
    let facts_before = daemon.sink.count();
    let reply = infer(
        &daemon.socket,
        &encode(&request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, HOLD_BEFORE_HEAD)],
            None,
        )),
    )
    .await;
    assert_eq!(reply.status, 200);
    let events = decode_events(&reply);
    assert_eq!(
        events.last(),
        Some(&InferenceEvent::Failed {
            reason: Name::new("upstream_status_504").unwrap(),
            retryable: true,
        })
    );
    let facts = attempts_of(&events);
    assert_eq!(facts.len(), 1, "{events:#?}");
    let fact = &facts[0];
    assert_eq!(fact.served_model, None);
    assert_eq!(fact.terminal_reason.as_deref(), Some("timeout"));
    assert_eq!(fact.counters, NativeCounters::default());
    assert_eq!(fact.settled_micros, None);
    assert_eq!(fact.cost_basis, Some(unknown_basis()));
    // The forwarder's refusal fact for the same attempt (DEF-724): keyed by
    // its zero-based ordinal, which the attempt fact numbers from 1.
    let refusals: Vec<UsageFact> = daemon.sink.0.lock().unwrap()[facts_before..]
        .iter()
        .filter(|fact| fact.kind == throttle::usage_fact::UsageKind::Refusal)
        .cloned()
        .collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].attempt + 1, fact.attempt);
    assert!(
        refusals[0]
            .event_id
            .ends_with(&format!("/a{}", refusals[0].attempt)),
        "{}",
        refusals[0].event_id
    );
    assert_eq!(refusals[0].settled_cost_micros, None);
    assert_attempt_twins_go_red(&events, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_completed_call_streams_each_attempt_as_it_settles_and_completed_lists_the_same() {
    let daemon = start_daemon().await;
    // Opus 4.8 declares `speed`; this account's upstream refuses it at the
    // head, and the serve loop strips it and retries.
    let mut fast = request(
        daemon.revision,
        ModelRef {
            pool: name("claude"),
            model: name("claude-opus-4-8"),
            effort: None,
        },
        vec![text(PromptRole::User, "hi")],
        None,
    );
    fast.controls.family_options =
        BoundedVec::new(vec![(name("speed"), OptionScalar::Name(name("fast")))]).unwrap();
    let reply = infer(&daemon.socket, &encode(&fast)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let events = decode_events(&reply);
    let facts = attempts_of(&events);
    assert_eq!(facts.len(), 2, "{events:#?}");
    // The refused attempt settled before the serving head: it follows
    // ServedModel, before any content.
    assert!(matches!(events[0], InferenceEvent::ServedModel(_)));
    assert_eq!(events[1], InferenceEvent::Attempt(facts[0].clone()));
    assert_eq!(facts[0].attempt, 1);
    assert_eq!(facts[0].served_model, None);
    assert_eq!(facts[0].terminal_reason.as_deref(), Some("http_400"));
    assert_eq!(facts[0].cost_basis, Some(unknown_basis()));
    // The serving attempt once its body ended, just before Completed.
    assert_eq!(
        events[events.len() - 2],
        InferenceEvent::Attempt(facts[1].clone())
    );
    assert_eq!(facts[1].attempt, 2);
    assert!(facts[1].served_model.is_some());
    assert_eq!(facts[1].terminal_reason, None);
    assert_eq!(facts[1].counters.output, Some(42));
    assert_eq!(
        facts[1].cost_basis.as_ref().map(|basis| basis.basis),
        Some(CostBasisKind::Subscription)
    );
    // Completed stays the authoritative list: the same facts.
    let outcome = completed(&events);
    assert_eq!(outcome.attempts, facts);
    assert_eq!(outcome.route.as_ref().map(|route| route.attempts), Some(2));
    assert_attempt_twins_go_red(&events, 2);
}

// ---------------------------------------------------------------------------
// Ingress identity and one dispatch per operation (L24 A02, DUR-14, DR-20)
// ---------------------------------------------------------------------------

fn sha256_of(frame: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(frame)))
}

/// A request whose class and attribution are not the defaults, so the
/// record shows them preserved rather than defaulted.
fn attributed(daemon: &Daemon, body_text: &str) -> InferenceRequest {
    let mut call = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, body_text)],
        Some("rk_session_9"),
    );
    call.request_class = RequestClass::Subagent;
    call.attribution = Attribution {
        session: Some("rk_session_9".to_owned()),
        agent: Some("agent-7".to_owned()),
        parent_agent: Some("agent-1".to_owned()),
        turn_key: Some("turn-3".to_owned()),
        ..Attribution::default()
    };
    call
}

/// `call` under another, fresh operation id.
fn under_a_fresh_operation(call: &InferenceRequest) -> InferenceRequest {
    let mut fresh = call.clone();
    fresh.operation_id = hv_contracts::ident::OperationId::new(&fresh_operation()).unwrap();
    fresh
}

/// Connect, send `frame` and keep the connection open (the provider holds a
/// `HOLD_BEFORE_HEAD` call until the caller hangs up).
async fn hold(socket: &Path, frame: &[u8]) -> tokio::net::UnixStream {
    let mut caller = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\n\r\n",
        frame.len()
    );
    caller.write_all(head.as_bytes()).await.unwrap();
    caller.write_all(frame).await.unwrap();
    caller
}

fn rows_of_operation(daemon: &Daemon, operation: &str) -> Vec<throttle::state::RequestLog> {
    daemon
        .state
        .recent_requests_snapshot()
        .into_iter()
        .filter(|row| {
            row.lineage
                .as_ref()
                .is_some_and(|lineage| lineage.operation_id.as_deref() == Some(operation))
        })
        .collect()
}

fn routed(
    rows: &[throttle::state::RequestLog],
    route: throttle::inference_outcome::RouteReason,
) -> Vec<throttle::state::RequestLog> {
    rows.iter()
        .filter(|row| {
            row.lineage
                .as_ref()
                .is_some_and(|lineage| lineage.route == route)
        })
        .cloned()
        .collect()
}

/// Why `row` does not carry the ingress identity of `call`, received as
/// `frame` from the local person, holding its operation or not.
fn identity_problems(
    row: &throttle::state::RequestLog,
    call: &InferenceRequest,
    frame: &[u8],
    holds_operation: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(lineage) = row.lineage.as_ref() else {
        return vec!["no lineage".to_owned()];
    };
    if lineage.operation_id.as_deref() != Some(call.operation_id.as_str()) {
        problems.push(format!("operation_id {:?}", lineage.operation_id));
    }
    if lineage.request_id.is_empty() {
        problems.push("no request id".to_owned());
    }
    let Some(ingress) = lineage.ingress.as_ref() else {
        problems.push("no ingress identity".to_owned());
        return problems;
    };
    if ingress.request_class != call.request_class.wire() {
        problems.push(format!("request class {}", ingress.request_class));
    }
    if ingress.principal != "local:1000" {
        problems.push(format!("principal {}", ingress.principal));
    }
    if ingress.attribution != call.attribution {
        problems.push(format!("attribution {:?}", ingress.attribution));
    }
    if ingress.payload_digest != sha256_of(frame) {
        problems.push(format!("payload digest {}", ingress.payload_digest));
    }
    if ingress.holds_operation != holds_operation {
        problems.push(format!("holds_operation {}", ingress.holds_operation));
    }
    problems
}

/// Why `facts` are not bound to `row`'s request record: each of them is keyed
/// under its request id (`<request id>` or `<request id>/a<n>`).
fn fact_binding_problems(facts: &[UsageFact], row: &throttle::state::RequestLog) -> Vec<String> {
    let request_id = &row.lineage.as_ref().unwrap().request_id;
    if facts.is_empty() {
        return vec!["no fact to bind".to_owned()];
    }
    facts
        .iter()
        .filter(|fact| {
            fact.event_id != *request_id && !fact.event_id.starts_with(&format!("{request_id}/a"))
        })
        .map(|fact| format!("fact {} is not under {request_id}", fact.event_id))
        .collect()
}

/// Why `attempts` are not bound to `identity`'s request record.
fn attempt_binding_problems(attempts: &[NativeAttempt], identity: &NativeIdentity) -> Vec<String> {
    attempts
        .iter()
        .filter(|attempt| {
            attempt.request_id != identity.request_id
                || attempt.operation_id != identity.operation_id
        })
        .map(|attempt| {
            format!(
                "attempt {} is under ({}, {})",
                attempt.upstream_attempt, attempt.request_id, attempt.operation_id
            )
        })
        .collect()
}

fn request_refusal_reason(reply: &Reply, expected: InferenceRefusal) -> String {
    let refusal: InferenceRequestRefusal =
        serde_json::from_slice(&reply.body).unwrap_or_else(|error| {
            panic!(
                "not a typed request refusal: {error}: {}",
                String::from_utf8_lossy(&reply.body)
            )
        });
    assert_eq!(refusal.refusal, expected);
    format!("{}: {}", refusal.refusal, refusal.detail.as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_terminal_lands_the_ingress_identity_on_the_request_record() {
    use throttle::inference_outcome::RouteReason;
    // This test sends five calls to the provider within a second. The pool's
    // cold start lets three through at once. Until VIBE-3285 the fourth was
    // held in silence for its rate token, about 2.5 seconds, and then
    // served; it is now answered at once with the capacity refusal and the
    // time to send it again. Pacing is not this test's subject, so its
    // account starts at the pool's ceiling, as a personal install's does:
    // six at once.
    let daemon = start_daemon_with(|config| {
        let traffic = &mut config.pools.claude.traffic_control;
        traffic.initial_rpm_per_account = traffic.max_rpm_per_account;
    })
    .await;

    // Completed, failed mid-stream and interrupted: the serve loop's rows,
    // every one under the one request id the route minted.
    for (body_text, terminal) in [
        ("list files", "completed"),
        (FAIL_MID_STREAM, "failed"),
        (CUT_MID_STREAM, "interrupted"),
    ] {
        let call = attributed(&daemon, body_text);
        let frame = encode(&call);
        let reply = infer(&daemon.socket, &frame).await;
        assert_eq!(reply.status, 200, "{terminal}");
        let operation = call.operation_id.as_str();
        wait_until("the call's rows", || {
            !rows_of_operation(&daemon, operation).is_empty()
        })
        .await;
        let rows = rows_of_operation(&daemon, operation);
        for row in &rows {
            assert_eq!(
                identity_problems(row, &call, &frame, true),
                Vec::<String>::new(),
                "{terminal}: {row:?}"
            );
        }
        let ids: std::collections::BTreeSet<String> = rows
            .iter()
            .map(|row| row.lineage.as_ref().unwrap().request_id.clone())
            .collect();
        assert_eq!(ids.len(), 1, "one request record: {terminal} {ids:?}");
        if terminal == "completed" {
            let outcome = completed(&decode_events(&reply));
            assert_eq!(
                outcome.request_id.map(|id| id.as_str().to_owned()),
                ids.into_iter().next(),
                "the outcome's request id is the record's"
            );
        }
    }

    // Answered without a stream (the provider refuses at the head): one
    // `unserved` row, which does not hold the operation.
    let call = attributed(&daemon, REFUSE_AT_THE_HEAD);
    let frame = encode(&call);
    let reply = infer(&daemon.socket, &frame).await;
    assert_eq!(reply.status, 200);
    assert!(matches!(
        decode_events(&reply).last(),
        Some(InferenceEvent::Failed { .. })
    ));
    let unserved = routed(
        &rows_of_operation(&daemon, call.operation_id.as_str()),
        RouteReason::Unserved,
    );
    assert_eq!(unserved.len(), 1, "{unserved:#?}");
    assert_eq!(unserved[0].status, 400);
    assert_eq!(
        identity_problems(&unserved[0], &call, &frame, false),
        Vec::<String>::new()
    );

    // Refused before dispatch (a stale catalogue revision): one `refused`
    // row, which does not hold the operation.
    let mut stale = attributed(&daemon, "hi");
    stale.catalog_revision = CatalogRevision(daemon.revision.0 ^ 1);
    let frame = encode(&stale);
    let reply = infer(&daemon.socket, &frame).await;
    assert_eq!(reply.status, 422);
    let refused = routed(
        &rows_of_operation(&daemon, stale.operation_id.as_str()),
        RouteReason::Refused,
    );
    assert_eq!(refused.len(), 1, "{refused:#?}");
    assert_eq!(
        identity_problems(&refused[0], &stale, &frame, false),
        Vec::<String>::new()
    );

    // A hang-up before the head: the guard's `interrupted` row carries the
    // identity under the route's request id, the one the abandoned
    // attempt's refusal fact is keyed under.
    let call = attributed(&daemon, HOLD_BEFORE_HEAD);
    let frame = encode(&call);
    let calls_before = daemon.upstream.len();
    let facts_before = daemon.sink.count();
    let caller = hold(&daemon.socket, &frame).await;
    wait_until("the provider to hold the call", || {
        daemon.upstream.len() == calls_before + 1
    })
    .await;
    drop(caller);
    let operation = call.operation_id.as_str().to_owned();
    wait_until("the interrupted row", || {
        !routed(
            &rows_of_operation(&daemon, &operation),
            RouteReason::Interrupted,
        )
        .is_empty()
    })
    .await;
    wait_until("the abandoned attempt's refusal fact", || {
        daemon.sink.count() > facts_before
    })
    .await;
    let rows = routed(
        &rows_of_operation(&daemon, &operation),
        RouteReason::Interrupted,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(
        identity_problems(&rows[0], &call, &frame, true),
        Vec::<String>::new()
    );
    let facts: Vec<UsageFact> = daemon.sink.0.lock().unwrap()[facts_before..].to_vec();
    assert_eq!(
        fact_binding_problems(&facts, &rows[0]),
        Vec::<String>::new()
    );
    // Sabotage twin: a guard that minted a fresh request id leaves its row
    // unbound from the abandoned attempt's record.
    let mut minted = rows[0].clone();
    minted.lineage.as_mut().unwrap().request_id = uuid::Uuid::new_v4().to_string();
    assert!(!fact_binding_problems(&facts, &minted).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_attempt_of_a_call_is_bound_to_its_request_record() {
    let daemon = start_daemon().await;
    let facts_before = daemon.sink.count();
    // The fast-mode self-heal: a header-stage `400` attempt, then the
    // serving one.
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
    let frame = encode(&fast);
    let calls_before = daemon.upstream.len();
    let reply = infer(&daemon.socket, &frame).await;
    assert_eq!(reply.status, 200);
    let outcome = completed(&decode_events(&reply));
    assert_eq!(outcome.attempts.len(), 2);
    assert_eq!(daemon.upstream.len(), calls_before + 2);
    let operation = fast.operation_id.as_str();
    wait_until("the serving attempt's row", || {
        !rows_of_operation(&daemon, operation).is_empty()
    })
    .await;
    wait_until("the header-stage attempt's refusal fact", || {
        daemon.sink.0.lock().unwrap()[facts_before..]
            .iter()
            .any(|fact| fact.kind == throttle::usage_fact::UsageKind::Refusal)
    })
    .await;
    let rows = rows_of_operation(&daemon, operation);
    for row in &rows {
        assert_eq!(
            identity_problems(row, &fast, &frame, true),
            Vec::<String>::new()
        );
        assert_eq!(
            Some(row.lineage.as_ref().unwrap().request_id.as_str()),
            outcome.request_id.as_ref().map(|id| id.as_str()),
        );
    }
    // The header-stage attempt left no row; its refusal fact is keyed under
    // the same request id.
    let facts: Vec<UsageFact> = daemon.sink.0.lock().unwrap()[facts_before..].to_vec();
    assert_eq!(
        fact_binding_problems(&facts, &rows[0]),
        Vec::<String>::new()
    );
}

#[test]
fn each_attempt_record_carries_its_request_record_s_keys() {
    let identity = test_identity();
    let context = NativeRouteContext::new(
        hv_contracts::ports::inference::ControlsReceipt::default(),
        std::collections::HashMap::new(),
        None,
        identity.clone(),
    );
    // A header-stage attempt, under the serve loop's request id.
    context.observe_header_stage(&header_stage(0, false, Some(400), false), 1_500);
    // A body-stage attempt: the row the serve loop wrote, stamped by the
    // route before it is observed.
    let mut lineage = throttle::inference_outcome::RequestLineage {
        request_id: identity.request_id.clone(),
        upstream_attempt: 2,
        ..Default::default()
    };
    context.stamp(&mut lineage);
    context.observe(
        &throttle::state::RequestLog {
            account: "acct-1".to_owned(),
            status: 200,
            lineage: Some(lineage),
            ..Default::default()
        },
        (None, None),
    );
    assert_eq!(
        attempt_binding_problems(&context.attempts(), &identity),
        Vec::<String>::new()
    );
    // Sabotage twin: a row written under a fresh id and never stamped is
    // an unbound attempt.
    context.observe(
        &throttle::state::RequestLog {
            account: "acct-1".to_owned(),
            status: 200,
            lineage: Some(throttle::inference_outcome::RequestLineage {
                request_id: uuid::Uuid::new_v4().to_string(),
                upstream_attempt: 3,
                ..Default::default()
            }),
            ..Default::default()
        },
        (None, None),
    );
    assert_eq!(
        attempt_binding_problems(&context.attempts(), &identity).len(),
        1
    );
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identical_repeat_after_completion_is_re_served_with_zero_upstream_calls() {
    use throttle::inference_outcome::RouteReason;
    let daemon = start_daemon().await;
    let call = attributed(&daemon, "list files");
    let frame = encode(&call);
    let first = infer(&daemon.socket, &frame).await;
    assert_eq!(first.status, 200);
    let original = decode_events(&first);
    let outcome = completed(&original);
    let request_id = outcome.request_id.clone().unwrap().as_str().to_owned();
    let operation = call.operation_id.as_str().to_owned();
    wait_until("the call's rows", || {
        !rows_of_operation(&daemon, &operation).is_empty()
    })
    .await;
    let calls = daemon.upstream.len();
    let facts = daemon.sink.count();
    let rows = rows_of_operation(&daemon, &operation).len();

    // The identical frame again: the recorded outcome, re-served under the
    // original's request id. Its metadata lines are the original's; the
    // content lines are not kept.
    let again = infer(&daemon.socket, &frame).await;
    assert_eq!(again.status, 200);
    assert!(
        again
            .head
            .contains(&format!("{RECONCILED_HEADER}: {request_id}")),
        "{}",
        again.head
    );
    let replayed = decode_events(&again);
    let metadata: Vec<InferenceEvent> = original
        .iter()
        .filter(|event| {
            matches!(
                event,
                InferenceEvent::ServedModel(_) | InferenceEvent::Attempt(_)
            ) || is_terminal(event)
        })
        .cloned()
        .collect();
    assert!(matches!(
        replayed.first(),
        Some(InferenceEvent::Redelivered { .. })
    ));
    assert_eq!(&replayed[1..], metadata);
    assert_eq!(completed(&replayed), outcome);
    // Reconstruction makes no external effect and no model call: no
    // upstream call or usage fact; one arrival audit row, no attempt.
    assert_eq!(daemon.upstream.len(), calls, "zero upstream calls");
    assert_eq!(daemon.sink.count(), facts, "zero usage facts");
    assert_eq!(rows_of_operation(&daemon, &operation).len(), rows + 1);
    assert_eq!(daemon.operations.in_flight(), 0);

    // Another payload under the same operation: refused typed, naming the
    // original, before any upstream byte; its row records its own digest
    // and does not hold the operation.
    let mut conflicting = call.clone();
    conflicting.messages = vec![text(PromptRole::User, "list other files")]
        .try_into()
        .unwrap();
    let conflicting_frame = encode(&conflicting);
    let refused = infer(&daemon.socket, &conflicting_frame).await;
    assert_eq!(refused.status, 409);
    let reason = request_refusal_reason(&refused, InferenceRefusal::OperationConflict);
    assert!(reason.starts_with("operation_conflict:"), "{reason}");
    assert!(reason.contains(&request_id), "{reason}");
    assert_eq!(daemon.upstream.len(), calls, "no dispatch for a conflict");
    let refused_rows = routed(
        &rows_of_operation(&daemon, &operation),
        RouteReason::Refused,
    );
    assert_eq!(refused_rows.len(), 1);
    assert_eq!(
        identity_problems(&refused_rows[0], &conflicting, &conflicting_frame, false),
        Vec::<String>::new()
    );
    // Sabotage twin: without the operation check the conflicting frame is
    // a second dispatch. Under a fresh operation id it reaches the
    // provider, and the counter above sees it.
    let twin = infer(
        &daemon.socket,
        &encode(&under_a_fresh_operation(&conflicting)),
    )
    .await;
    assert_eq!(twin.status, 200);
    completed(&decode_events(&twin));
    assert_eq!(daemon.upstream.len(), calls + 1);
}

fn recorded_metadata(events: &[InferenceEvent]) -> Vec<InferenceEvent> {
    events
        .iter()
        .filter(|event| {
            matches!(
                event,
                InferenceEvent::ServedModel(_) | InferenceEvent::Attempt(_)
            ) || is_terminal(event)
        })
        .cloned()
        .collect()
}

fn redelivery_problems(events: &[InferenceEvent]) -> Vec<&'static str> {
    let mut problems = Vec::new();
    if !matches!(events.first(), Some(InferenceEvent::Redelivered { .. })) {
        problems.push("missing first redelivered");
    }
    if events
        .iter()
        .filter(|event| matches!(event, InferenceEvent::Redelivered { .. }))
        .count()
        != 1
    {
        problems.push("not exactly one redelivered");
    }
    let mut redelivered = false;
    for event in events {
        if matches!(event, InferenceEvent::Redelivered { .. }) {
            redelivered = true;
        } else if redelivered
            && !matches!(
                event,
                InferenceEvent::ServedModel(_)
                    | InferenceEvent::Attempt(_)
                    | InferenceEvent::Completed(_)
                    | InferenceEvent::Failed { .. }
                    | InferenceEvent::Interrupted
            )
        {
            problems.push("content follows redelivered");
        }
    }
    problems
}

async fn settled_redelivery(
    body_text: &str,
) -> (
    Daemon,
    InferenceRequest,
    Vec<InferenceEvent>,
    Vec<InferenceEvent>,
) {
    let daemon = start_daemon().await;
    let call = attributed(&daemon, body_text);
    let frame = encode(&call);
    let first = infer(&daemon.socket, &frame).await;
    assert_eq!(first.status, 200);
    let original = decode_events(&first);
    assert!(original.iter().any(is_terminal));
    let again = infer(&daemon.socket, &frame).await;
    assert_eq!(again.status, 200);
    let events = decode_events(&again);
    (daemon, call, original, events)
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_repeat_opens_with_redelivered_then_the_recorded_metadata_lines() {
    for body_text in ["list files", FAIL_MID_STREAM, CUT_MID_STREAM] {
        let (daemon, call, original, events) = settled_redelivery(body_text).await;
        assert_eq!(redelivery_problems(&events), Vec::<&str>::new());
        assert_eq!(&events[1..], recorded_metadata(&original));
        let InferenceEvent::Redelivered {
            original_request_id,
            request_id,
            operation_id,
            content,
        } = &events[0]
        else {
            panic!("first is not redelivered")
        };
        assert_eq!(operation_id, &call.operation_id);
        assert_eq!(*content, RedeliveredContent::MetadataOnly);
        assert_ne!(original_request_id, request_id);
        let rows = rows_of_operation(&daemon, call.operation_id.as_str());
        let physical: Vec<_> = rows
            .iter()
            .filter(|row| {
                row.lineage
                    .as_ref()
                    .unwrap()
                    .ingress
                    .as_ref()
                    .unwrap()
                    .holds_operation
            })
            .collect();
        assert!(!physical.is_empty());
        assert!(physical
            .iter()
            .all(|row| row.lineage.as_ref().unwrap().request_id == original_request_id.as_str()));
        if matches!(original.last(), Some(InferenceEvent::Completed(_))) {
            assert_eq!(
                completed(&original).request_id.as_ref(),
                Some(original_request_id)
            );
        }
        let again = infer(&daemon.socket, &encode(&call)).await;
        let again = decode_events(&again);
        let InferenceEvent::Redelivered {
            original_request_id: original_again,
            request_id: delivery_again,
            ..
        } = &again[0]
        else {
            panic!("next repeat is not redelivered")
        };
        assert_eq!(original_again, original_request_id);
        assert_ne!(delivery_again, request_id);
        assert_eq!(&again[1..], &events[1..]);
        assert_eq!(daemon.upstream.len(), 1);
    }
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_serve_never_emits_redelivered() {
    for body_text in ["list files", FAIL_MID_STREAM, CUT_MID_STREAM] {
        let (daemon, _, original, _) = settled_redelivery(body_text).await;
        assert!(matches!(
            original.first(),
            Some(InferenceEvent::ServedModel(_))
        ));
        assert!(!original
            .iter()
            .any(|event| matches!(event, InferenceEvent::Redelivered { .. })));
        assert_eq!(daemon.upstream.len(), 1);
    }
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_content_line_follows_redelivered() {
    for body_text in ["list files", FAIL_MID_STREAM, CUT_MID_STREAM] {
        let (_, _, original, events) = settled_redelivery(body_text).await;
        assert!(original
            .iter()
            .any(|event| matches!(event, InferenceEvent::TextDelta { .. })));
        assert_eq!(redelivery_problems(&events), Vec::<&str>::new());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sabotage_emitting_a_text_delta_after_redelivered_turns_the_test_red() {
    let (_, _, _, mut events) = settled_redelivery("list files").await;
    assert_eq!(redelivery_problems(&events), Vec::<&str>::new());
    events.insert(
        1,
        InferenceEvent::TextDelta {
            text: Content::new("duplicate output").unwrap(),
        },
    );
    assert_eq!(
        redelivery_problems(&events),
        vec!["content follows redelivered"]
    );
}

fn redelivery_usage_problems(before: usize, facts: &[UsageFact]) -> Vec<&'static str> {
    if facts.len() == before {
        Vec::new()
    } else {
        vec!["redelivery recorded usage"]
    }
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redelivery_writes_no_second_usage_fact() {
    use throttle::inference_outcome::RouteReason;
    let daemon = start_daemon().await;
    let call = attributed(&daemon, "list files");
    let frame = encode(&call);
    let first = infer(&daemon.socket, &frame).await;
    let original_id = completed(&decode_events(&first)).request_id.unwrap();
    let before = daemon.sink.count();
    assert!(before > 0, "the first serve records usage");
    let again = infer(&daemon.socket, &frame).await;
    let events = decode_events(&again);
    assert_eq!(redelivery_problems(&events), Vec::<&str>::new());
    assert_eq!(
        redelivery_usage_problems(before, &daemon.sink.0.lock().unwrap()),
        Vec::<&str>::new()
    );
    let rows = routed(
        &rows_of_operation(&daemon, call.operation_id.as_str()),
        RouteReason::Redelivered,
    );
    assert_eq!(rows.len(), 1);
    let audit = &rows[0];
    let lineage = audit.lineage.as_ref().unwrap();
    let InferenceEvent::Redelivered { request_id, .. } = &events[0] else {
        panic!("no marker")
    };
    assert_eq!(lineage.request_id, request_id.as_str());
    assert_eq!(
        lineage.original_request_id.as_deref(),
        Some(original_id.as_str())
    );
    assert_eq!(
        lineage.operation_id.as_deref(),
        Some(call.operation_id.as_str())
    );
    assert!(!lineage.ingress.as_ref().unwrap().holds_operation);
    assert_eq!(lineage.upstream_attempt, 0);
    assert!(audit.account.is_empty());
    assert!(audit.outcome.is_none());
    assert_eq!(
        identity_problems(audit, &call, &frame, false),
        Vec::<String>::new()
    );
    assert!(
        throttle::inference_outcome::resolve_turns(&rows).is_empty(),
        "no attempt fact from an arrival audit"
    );
    assert_eq!(daemon.upstream.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sabotage_recording_usage_on_a_redelivery_turns_the_test_red() {
    let (daemon, _, _, _) = settled_redelivery("list files").await;
    let mut facts = daemon.sink.0.lock().unwrap().clone();
    let before = facts.len();
    assert!(before > 0);
    assert_eq!(
        redelivery_usage_problems(before, &facts),
        Vec::<&str>::new()
    );
    facts.push(facts.last().unwrap().clone());
    assert_eq!(
        redelivery_usage_problems(before, &facts),
        vec!["redelivery recorded usage"]
    );
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operation_conflict_and_operation_in_custody_carry_their_typed_rows_and_request_ids() {
    let daemon = start_daemon().await;
    let call = attributed(&daemon, HOLD_BEFORE_HEAD);
    let frame = encode(&call);
    let original = hold(&daemon.socket, &frame).await;
    wait_until("the original dispatch", || daemon.upstream.len() == 1).await;
    let repeat = infer(&daemon.socket, &frame).await;
    assert_eq!(repeat.status, 409);
    let running = request_refusal_reason(&repeat, InferenceRefusal::OperationInCustody);
    let mut conflict = call.clone();
    conflict.messages = vec![text(PromptRole::User, "different payload")]
        .try_into()
        .unwrap();
    let conflicting = infer(&daemon.socket, &encode(&conflict)).await;
    assert_eq!(conflicting.status, 409);
    let detail = request_refusal_reason(&conflicting, InferenceRefusal::OperationInCustody);
    drop(original);
    wait_until("original interrupted", || {
        !interrupted_rows(&daemon).is_empty()
    })
    .await;
    let rows = interrupted_rows(&daemon);
    let request_id = &rows[0].lineage.as_ref().unwrap().request_id;
    assert!(running.contains(request_id), "{running}");
    assert!(detail.contains(request_id), "{detail}");
    assert!(detail.contains(call.operation_id.as_str()));
    assert_eq!(daemon.upstream.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_request_invalid_carries_the_typed_request_invalid_row() {
    let daemon = start_daemon().await;
    for frame in [b"not JSON".to_vec(), b"{}".to_vec()] {
        let reply = infer_frame(&daemon.socket, frame).await;
        assert_eq!(reply.status, 400);
        let detail = request_refusal_reason(&reply, InferenceRefusal::RequestInvalid);
        assert!(!detail.is_empty());
    }
    assert_eq!(daemon.upstream.len(), 0);
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identical_repeat_while_the_original_runs_is_refused_with_no_second_dispatch() {
    use throttle::inference_outcome::RouteReason;
    let daemon = start_daemon().await;
    let call = attributed(&daemon, HOLD_BEFORE_HEAD);
    let frame = encode(&call);
    let calls = daemon.upstream.len();
    let original = hold(&daemon.socket, &frame).await;
    wait_until("the provider to hold the original", || {
        daemon.upstream.len() == calls + 1
    })
    .await;
    assert_eq!(daemon.operations.in_flight(), 1);

    // The identical frame while the original runs: refused typed, and no
    // second dispatch.
    let repeat = infer(&daemon.socket, &frame).await;
    assert_eq!(repeat.status, 409);
    let running = request_refusal_reason(&repeat, InferenceRefusal::OperationInCustody);
    assert!(running.starts_with("operation_in_custody:"), "{running}");
    assert!(running.contains("is still running"), "{running}");
    assert_eq!(
        daemon.upstream.len(),
        calls + 1,
        "no second dispatch while the original may still run"
    );
    // Sabotage twin: the same frame under a fresh operation id is
    // dispatched while the original runs: the counter sees a second
    // dispatch.
    let twin = hold(&daemon.socket, &encode(&under_a_fresh_operation(&call))).await;
    wait_until("the twin's dispatch", || daemon.upstream.len() == calls + 2).await;
    drop(twin);

    // The original's caller hangs up: its effect is unknown. The refusal
    // above named it, and an identical repeat is still not dispatched.
    drop(original);
    let operation = call.operation_id.as_str().to_owned();
    wait_until("the original's interrupted row", || {
        !routed(
            &rows_of_operation(&daemon, &operation),
            RouteReason::Interrupted,
        )
        .is_empty()
    })
    .await;
    let interrupted = routed(
        &rows_of_operation(&daemon, &operation),
        RouteReason::Interrupted,
    );
    let original_id = interrupted[0].lineage.as_ref().unwrap().request_id.clone();
    assert!(
        running.contains(&original_id),
        "{running} names {original_id}"
    );
    wait_until("no operation in flight", || {
        daemon.operations.in_flight() == 0
    })
    .await;
    let after = infer(&daemon.socket, &frame).await;
    assert_eq!(after.status, 409);
    let unknown = request_refusal_reason(&after, InferenceRefusal::OperationInCustody);
    assert!(unknown.starts_with("operation_in_custody:"), "{unknown}");
    assert!(unknown.contains("effect unknown"), "{unknown}");
    assert!(unknown.contains(&original_id), "{unknown}");
    assert_eq!(daemon.upstream.len(), calls + 2);
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_memory_entry_gone_terminal_retry_accepts_only_the_original_digest() {
    let daemon = start_daemon_keeping(0).await;
    let call = attributed(&daemon, "list files");
    let frame = encode(&call);
    let first = infer(&daemon.socket, &frame).await;
    assert_eq!(first.status, 200);
    let original = completed(&decode_events(&first)).request_id.unwrap();
    let calls = daemon.upstream.len();
    let repeat = infer(&daemon.socket, &frame).await;
    assert_eq!(repeat.status, 200);
    let retried = completed(&decode_events(&repeat)).request_id.unwrap();
    assert_ne!(original, retried, "terminal retry has a new request id");
    assert_eq!(
        daemon.upstream.len(),
        calls + 1,
        "exactly one retry dispatch"
    );
    let facts = daemon.sink.count();
    let mut conflicting = call.clone();
    conflicting.messages = vec![text(PromptRole::User, "list other files")]
        .try_into()
        .unwrap();
    let refused = infer(&daemon.socket, &encode(&conflicting)).await;
    assert_eq!(refused.status, 409);
    let reason = request_refusal_reason(&refused, InferenceRefusal::OperationConflict);
    assert!(reason.starts_with("operation_conflict:"), "{reason}");
    assert_eq!(
        daemon.upstream.len(),
        calls + 1,
        "no dispatch for a conflict"
    );
    assert_eq!(daemon.sink.count(), facts, "no usage for a conflict");
}

/// One arrival of an operation the service has never seen: one dispatch, one
/// request id on the operation's records (one arrival leaves more than one row
/// there, all under its one request id) and one usage fact, counted at the
/// provider stand-in, in the request record and at the usage sink.
async fn assert_a_first_arrival_is_one_of_each(daemon: &Daemon, body_text: &str) {
    let call = under_a_fresh_operation(&attributed(daemon, body_text));
    let operation = call.operation_id.as_str().to_owned();
    assert!(
        rows_of_operation(daemon, &operation).is_empty(),
        "the service has never seen this operation"
    );
    let calls = daemon.upstream.len();
    let facts = daemon.sink.count();
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(reply.status, 200);
    completed(&decode_events(&reply));
    wait_until("the call's row and its fact", || {
        !rows_of_operation(daemon, &operation).is_empty() && daemon.sink.count() > facts
    })
    .await;
    assert_eq!(
        daemon.upstream.len(),
        calls + 1,
        "OBSERVED {} calls at the provider stand-in for one arrival; EXPECTED 1",
        daemon.upstream.len() - calls
    );
    let ids: std::collections::BTreeSet<String> = rows_of_operation(daemon, &operation)
        .iter()
        .map(|row| row.lineage.as_ref().unwrap().request_id.clone())
        .collect();
    assert_eq!(
        ids.len(),
        1,
        "OBSERVED {} request ids on the operation's records for one arrival; EXPECTED 1: {ids:?}",
        ids.len()
    );
    assert_eq!(
        daemon.sink.count(),
        facts + 1,
        "OBSERVED {} usage facts for one arrival; EXPECTED 1",
        daemon.sink.count() - facts
    );
}

// What the engine's re-send after "nothing was sent" rests on, at the
// service: the request a client held back because no byte of it was written
// arrives here ONCE, as any first arrival does. The client's half is hv-agent's
// `a_call_that_never_reached_the_daemon_and_is_started_again_reaches_it_once_with_the_same_frame`.
// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_the_service_never_saw_arrives_once_as_one_dispatch_one_record_one_fact() {
    let daemon = start_daemon().await;
    assert_a_first_arrival_is_one_of_each(&daemon, "list files").await;
}

// The same with nothing of any earlier operation in memory, as after a
// restart: the route keeps no resolved operation (`keeping(0)`), and the store
// already holds another operation's rows. Not a process restart: the child
// process tests of native_inference_durability.rs drive those.
// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_no_operation_kept_in_memory_a_never_seen_operation_still_arrives_once() {
    let daemon = start_daemon_keeping(0).await;
    assert_a_first_arrival_is_one_of_each(&daemon, "list files").await;
    assert_a_first_arrival_is_one_of_each(&daemon, "list other files").await;
}

// CP17: the provider reads the committed database through an independent,
// read-only connection at arrival, before it sends any response. A later
// terminal write or background flush cannot repair this observation.
fn committed_request_rows(path: &Path) -> Vec<throttle::state::RequestLog> {
    use rusqlite::OptionalExtension as _;
    let connection = rusqlite::Connection::open_with_flags(
        path.with_extension("sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let encoded: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM kv WHERE key = 'recent_requests'",
            [],
            |row| row.get(0),
        )
        .optional()
        .unwrap();
    encoded.map_or_else(Vec::new, |bytes| serde_json::from_slice(&bytes).unwrap())
}

// req: THR-FR-120
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_row_commits_before_dispatch_on_the_local_socket_path() {
    let daemon = start_daemon_with_store(|_| {}, true).await;
    let call = attributed(&daemon, "list files");
    let frame = encode(&call);
    let reply = infer(&daemon.socket, &frame).await;
    assert_eq!(reply.status, 200);
    let request_id = completed(&decode_events(&reply)).request_id.unwrap();
    assert_eq!(daemon.upstream.len(), 1, "the real pipeline dispatched");
    let observations = daemon.upstream.rows_at_dispatch.lock().unwrap();
    assert_eq!(observations.len(), 1);
    let row = observations[0]
        .iter()
        .find(|row| {
            row.lineage
                .as_ref()
                .is_some_and(|lineage| lineage.request_id == request_id.as_str())
        })
        .expect(
            "CP17: the local request row must be committed before the provider receives the call",
        );
    assert_eq!(
        identity_problems(row, &call, &frame, true),
        Vec::<String>::new()
    );
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp17_process_helper() {
    let Ok(root) = std::env::var("HV_CP17_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let mode = std::env::var("HV_CP17_MODE").unwrap();
    let daemon = start_daemon_with_store(|_| {}, true).await;
    let frame_path = root.join("frame.json");
    let frame = if frame_path.exists() {
        std::fs::read(&frame_path).unwrap()
    } else {
        let frame = encode(&attributed(&daemon, "list files"));
        std::fs::write(&frame_path, &frame).unwrap();
        frame
    };
    if mode == "prepare" {
        let mut store =
            hv_inference::store::sqlite::SqliteStore::open(&root.join("state.sqlite")).unwrap();
        store.migrate().unwrap();
        return;
    }
    let frame = if mode == "race" || mode == "terminal_conflict" {
        let mut call: InferenceRequest = serde_json::from_slice(&frame).unwrap();
        let racer = std::env::var("HV_CP17_RACER").unwrap_or_else(|_| "conflict".to_owned());
        call.messages = vec![text(PromptRole::User, &format!("race payload {racer}"))]
            .try_into()
            .unwrap();
        let frame = encode(&call);
        std::fs::write(root.join(format!("frame-{racer}.json")), &frame).unwrap();
        frame
    } else {
        frame
    };
    if mode == "fail" {
        let call: InferenceRequest = serde_json::from_slice(&frame).unwrap();
        daemon
            .state
            .native_record(None, call.operation_id.as_str())
            .unwrap();
        let conn = rusqlite::Connection::open(root.join("state.sqlite")).unwrap();
        conn.execute_batch("CREATE TRIGGER refuse_claim BEFORE INSERT ON hv_inference_requests BEGIN SELECT RAISE(ABORT, 'proof commit failure'); END;").unwrap();
    }
    let reply = infer(&daemon.socket, &frame).await;
    std::fs::write(
        root.join(
            std::env::var("HV_CP17_RACER")
                .map(|id| format!("reply-{id}"))
                .unwrap_or_else(|_| "reply".to_owned()),
        ),
        format!("{}\n{}", reply.status, String::from_utf8_lossy(&reply.body)),
    )
    .unwrap();
    if mode == "race" {
        assert!(reply.status == 200 || reply.status == 409);
        if reply.status == 409 {
            assert!(String::from_utf8_lossy(&reply.body).contains("operation_in_custody"));
        }
    } else if mode == "terminal_conflict" {
        assert_eq!(reply.status, 409);
        assert!(String::from_utf8_lossy(&reply.body).contains("operation_conflict"));
    } else if mode == "replay" {
        assert_eq!(reply.status, 409);
        let reason = request_refusal_reason(&reply, InferenceRefusal::OperationInCustody);
        assert!(reason.contains("durable request record"));
        let mut conflict: InferenceRequest = serde_json::from_slice(&frame).unwrap();
        conflict.messages = vec![text(PromptRole::User, "another payload")]
            .try_into()
            .unwrap();
        let refused = infer(&daemon.socket, &encode(&conflict)).await;
        assert_eq!(refused.status, 409);
        request_refusal_reason(&refused, InferenceRefusal::OperationInCustody);
    } else if mode == "fail" {
        assert_eq!(reply.status, 503);
        assert!(String::from_utf8_lossy(&reply.body).contains("native_record_unavailable"));
    } else {
        assert_eq!(reply.status, 200);
    }
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fallback_never_reads_the_memory_ring() {
    let daemon = start_daemon().await;
    let call = attributed(&daemon, "list files");
    let frame = encode(&call);
    let principal = NativePrincipal::local_person(1000);
    let identity = throttle::native_inference::NativeIdentity::of(
        &call,
        &principal,
        uuid::Uuid::new_v4().to_string(),
        throttle::native_inference::payload_digest(&frame),
    );
    let mut display =
        throttle::native_inference::refused_row(&call, &identity, 0, Default::default(), 1);
    identity.stamp(display.lineage.as_mut().unwrap(), true);
    daemon.state.record_request(display);
    assert_eq!(
        throttle::native_inference::durable_match(&daemon.state, &identity.operation_key())
            .unwrap(),
        None
    );
    let reply = infer(&daemon.socket, &frame).await;
    assert_eq!(reply.status, 200);
    assert_eq!(daemon.upstream.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_reasoning_scope_drops_old_bytes_and_carries_the_new_token() {
    let daemon = start_daemon_with(|config| {
        let mut second = config.accounts[0].clone();
        second.name = "acct-2".into();
        config.accounts.push(second);
    })
    .await;
    daemon.state.set_pinned(Some("acct-1".to_owned()));
    let first_events = first_turn(&daemon, Some("scope-change")).await;
    let block_ref = block_ref_of(&first_events).expect("the first turn stores an opaque block");
    let old_scope = first_events
        .iter()
        .find_map(|event| match event {
            InferenceEvent::OpaqueReasoning {
                reasoning_scope: Some(scope),
                ..
            } => Some(scope.clone()),
            _ => None,
        })
        .expect("the first turn mints a scope token");
    let old_bytes = throttle::test_support::daemon::stored_thinking_block_fixture().bytes;

    daemon.state.set_pinned(Some("acct-2".to_owned()));
    let mut stale_reasoning = reasoning(block_ref.as_str());
    if let Part::Reasoning { scope, .. } = &mut stale_reasoning {
        *scope = Some(name(&old_scope));
    }
    let mut replay = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(PromptRole::Assistant, vec![stale_reasoning, tool_use()]),
            message(PromptRole::User, vec![tool_result()]),
        ],
        Some("scope-change"),
    );
    replay.reasoning_scope = Some(old_scope.clone());
    let reply = infer(&daemon.socket, &encode(&replay)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let events = decode_events(&reply);
    let outcome = completed(&events);
    let new_scope = outcome
        .route
        .as_ref()
        .and_then(|route| route.reasoning_scope.clone())
        .expect("the changed placement reports its current scope");
    assert_ne!(new_scope, old_scope, "observed scope token did not change");
    assert!(events.iter().any(|event| matches!(
        event,
        InferenceEvent::OpaqueReasoning {
            reasoning_scope: Some(scope),
            ..
        } if scope == &new_scope
    )));
    assert!(outcome.replay.iter().any(|disposition| matches!(
        disposition,
        ReplayDisposition::DroppedScopeChanged {
            artefact_scope: Some(scope),
            ..
        } if scope == &old_scope
    )));
    let sent = daemon.upstream.get(1).body;
    assert!(
        !sent
            .windows(old_bytes.len())
            .any(|window| window == old_bytes),
        "old opaque block bytes crossed the changed-scope boundary"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_reasoning_scope_sends_the_block_without_a_disposition() {
    let daemon = start_daemon().await;
    let first_events = first_turn(&daemon, Some("same-scope")).await;
    let block_ref = block_ref_of(&first_events).expect("the first turn stores an opaque block");
    let scope = first_events
        .iter()
        .find_map(|event| match event {
            InferenceEvent::OpaqueReasoning {
                reasoning_scope: Some(scope),
                ..
            } => Some(scope.clone()),
            _ => None,
        })
        .expect("the first turn mints a scope token");
    let mut held_reasoning = reasoning(block_ref.as_str());
    if let Part::Reasoning {
        scope: part_scope, ..
    } = &mut held_reasoning
    {
        *part_scope = Some(name(&scope));
    }
    let mut replay = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(PromptRole::Assistant, vec![held_reasoning, tool_use()]),
            message(PromptRole::User, vec![tool_result()]),
        ],
        Some("same-scope"),
    );
    replay.reasoning_scope = Some(scope.clone());
    let reply = infer(&daemon.socket, &encode(&replay)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let outcome = completed(&decode_events(&reply));
    assert!(
        outcome.replay.is_empty(),
        "same-scope replay: {:?}",
        outcome.replay
    );
    let sent = daemon.upstream.get(1).body;
    let fixture = throttle::test_support::daemon::stored_thinking_block_fixture();
    assert!(sent
        .windows(fixture.bytes.len())
        .any(|window| window == fixture.bytes));
    assert_eq!(
        outcome.route.and_then(|route| route.reasoning_scope),
        Some(scope)
    );
}

/// VIBE-3642, table-driven over EVERY row the catalogue serves: a follow-up
/// that names its first call's own scope is served, on each model. The scope
/// was minted on the account's provider-default model and checked on the
/// requested model, so only the default's own scope could be served again:
/// a session on any other model failed right after its first tool result. A
/// new catalogue row is covered by this table the day it is listed.
// req: THR-FR-11
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_listed_models_first_scope_is_served_again_on_its_follow_up() {
    let daemon = start_daemon().await;
    let document = catalog(&daemon.socket).await;
    let rows: Vec<ModelRef> = document
        .models
        .iter()
        .filter(|row| row.admitted)
        .map(|row| row.model.clone())
        .collect();
    assert!(
        rows.len() >= 2,
        "the table needs the default row and at least one other; OBSERVED {rows:?}"
    );
    let mut refused = Vec::new();
    for model in rows {
        let session = format!("scope-{}", model.model.as_str());
        let first = request(
            daemon.revision,
            model.clone(),
            vec![text(PromptRole::User, "list files")],
            Some(&session),
        );
        let reply = infer(&daemon.socket, &encode(&first)).await;
        assert_eq!(
            reply.status,
            200,
            "the first call on {}: {}",
            model.model.as_str(),
            String::from_utf8_lossy(&reply.body)
        );
        let scope = completed(&decode_events(&reply))
            .route
            .and_then(|route| route.reasoning_scope)
            .unwrap_or_else(|| {
                panic!("the first call on {} names its scope", model.model.as_str())
            });
        let mut follow_up = request(
            daemon.revision,
            model.clone(),
            vec![
                text(PromptRole::User, "list files"),
                message(PromptRole::Assistant, vec![tool_use()]),
                message(PromptRole::User, vec![tool_result()]),
            ],
            Some(&session),
        );
        follow_up.reasoning_scope = Some(scope);
        let reply = infer(&daemon.socket, &encode(&follow_up)).await;
        if reply.status != 200 {
            refused.push(format!(
                "{} -> {} {}",
                model.model.as_str(),
                reply.status,
                String::from_utf8_lossy(&reply.body)
            ));
        }
    }
    assert!(
        refused.is_empty(),
        "OBSERVED follow-ups refused with their own first call's scope: {refused:?}; EXPECTED \
         every listed model served again on its own scope (VIBE-3642)"
    );
}

/// VIBE-3642, the two-account road (rocket-review's read on the published
/// C5 and C6): a home with a subscription account and an API-key account,
/// whose provider defaults differ (claude-sonnet-4-6 and claude-haiku-5-5).
/// When the API-key account serves the default model's first call, the
/// scope was minted on THAT account's default and checked on the requested
/// model, so even the catalogue's default model failed after its first tool
/// result.
// req: THR-FR-11
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_models_scope_is_served_again_when_an_account_of_another_provider_default_serves(
) {
    let daemon = start_daemon_with(|config| {
        let mut api = config.accounts[0].clone();
        api.name = "acct-api".into();
        api.provider = throttle::provider::Provider::AnthropicApi;
        api.credential = Some(throttle::credential::Credential::Apikey {
            key: "native-route-api-key".into(),
        });
        config.accounts.push(api);
    })
    .await;
    daemon.state.set_pinned(Some("acct-api".to_owned()));
    let first = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "list files")],
        Some("two-account-scope"),
    );
    let reply = infer(&daemon.socket, &encode(&first)).await;
    assert_eq!(
        reply.status,
        200,
        "the first call: {}",
        String::from_utf8_lossy(&reply.body)
    );
    let scope = completed(&decode_events(&reply))
        .route
        .and_then(|route| route.reasoning_scope)
        .expect("the first call names its scope");
    let mut follow_up = request(
        daemon.revision,
        sonnet(),
        vec![
            text(PromptRole::User, "list files"),
            message(PromptRole::Assistant, vec![tool_use()]),
            message(PromptRole::User, vec![tool_result()]),
        ],
        Some("two-account-scope"),
    );
    follow_up.reasoning_scope = Some(scope);
    let reply = infer(&daemon.socket, &encode(&follow_up)).await;
    assert_eq!(
        reply.status,
        200,
        "OBSERVED {} {}; EXPECTED the default model's follow-up served on the scope the \
         API-key account's first call named (VIBE-3642, the two-account road)",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unservable_reasoning_scope_refuses_before_dispatch() {
    let daemon = start_daemon().await;
    let mut request = request(
        daemon.revision,
        sonnet(),
        vec![text(PromptRole::User, "no placement")],
        Some("unservable-scope"),
    );
    request.reasoning_scope = Some("rs_unservable_scope".to_owned());
    let reply = infer(&daemon.socket, &encode(&request)).await;
    assert_eq!(reply.status, 422);
    let error: InferenceError = serde_json::from_slice(&reply.body).unwrap();
    assert!(matches!(
        error,
        InferenceError::ReasoningScopeChanged {
            reasoning_scope: Some(scope)
        } if scope == "rs_unservable_scope"
    ));
    assert_eq!(daemon.upstream.len(), 0, "the refusal dispatched upstream");
}

#[test]
fn the_scope_sabotage_twin_rejects_a_pinned_old_token() {
    let old_scope = throttle::native_inference::reasoning_scope_token(
        "claude-sonnet-4-6",
        Engine::Native,
        "acct-1",
    );
    let new_scope = throttle::native_inference::reasoning_scope_token(
        "claude-sonnet-4-6",
        Engine::Native,
        "acct-2",
    );
    assert_ne!(old_scope, new_scope, "sabotage twin pinned the old token");
    let identity = throttle::native_inference::NativeIdentity::of(
        &request(
            CatalogRevision(0),
            sonnet(),
            vec![text(PromptRole::User, "sabotage")],
            Some("sabotage"),
        ),
        &NativePrincipal::local_person(1000),
        "sabotage-request".to_owned(),
        "sabotage-digest".to_owned(),
    );
    let context = throttle::native_inference::NativeRouteContext::new(
        Default::default(),
        Default::default(),
        None,
        identity,
    );
    context.set_reasoning_replay(
        Some(old_scope.clone()),
        vec![throttle::native_inference::HeldReasoning {
            block_ref: Id::new("sabotage-block").unwrap(),
            scope: Some(old_scope),
            bytes: br#"{"type":"redacted_thinking"}"#.to_vec(),
        }],
    );
    let filtered =
        context.prepare_reasoning_body(br#"{"thinking":{"type":"redacted_thinking"}}"#, new_scope);
    assert!(String::from_utf8_lossy(&filtered).contains("redacted_thinking"));
    assert!(context
        .replay()
        .iter()
        .any(|disposition| matches!(disposition, ReplayDisposition::DroppedScopeChanged { .. })));
}

// ---------------------------------------------------------------------------
// THR-CACHE-MARKS (PRD THR-FR-17; wave row 5b-11): the provider's cache marks
// at the provider's door.
// ---------------------------------------------------------------------------

/// One cache mark, as a body carries it.
const CACHE_MARK: &[u8] = br#""cache_control":{"type":"ephemeral"}"#;

fn cache_marks_in(body: &[u8]) -> usize {
    body.windows(CACHE_MARK.len())
        .filter(|window| *window == CACHE_MARK)
        .count()
}

/// `request` with the cache intent the engine sends on a main call.
fn with_cache_intent(mut request: InferenceRequest) -> InferenceRequest {
    request.cache_intent = Some(
        serde_json::from_value(serde_json::json!({
            "segment_ids": ["tools@d1", "history@t1", "turn@u1"],
            "segment_revisions": [1, 2, 1],
            "block_boundaries": [0, 1],
            "stability_class": ["frozen", "session", "turn"],
            "reuse_horizon": "turn",
            "remaining_reuse": null,
            "scope": "session",
            "retention_ceiling": "inherit_strictest",
            "deadline": null,
            "permitted_profile": null
        }))
        .unwrap(),
    );
    request
}

/// m3 and m5 at the provider's door, through the real daemon. A call with the
/// engine's cache intent reaches the provider with its mark (the control of
/// the two "no mark" asserts); the same call with no intent reaches it with
/// none; and when the provider answers the first attempt with 529 and the
/// serve loop replays the call on the other account, the first attempt
/// carried the mark and the replay carries none: a cache written on another
/// account is one the conversation's next call does not read.
// req: THR-FR-17
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cache_marks_reach_the_calls_first_account_and_never_a_replay_on_another() {
    let daemon = start_daemon_with(|config| {
        let mut second = config.accounts[0].clone();
        second.name = "acct-2".into();
        config.accounts.push(second);
    })
    .await;
    let call = |body: &str| {
        request(
            daemon.revision,
            sonnet(),
            vec![text(PromptRole::User, body)],
            None,
        )
    };

    // The control: a call nothing refuses carries its mark to the provider.
    let reply = infer(
        &daemon.socket,
        &encode(&with_cache_intent(call("list files"))),
    )
    .await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(daemon.upstream.len(), 1);
    let marked = cache_marks_in(&daemon.upstream.get(0).body);
    assert_eq!(
        marked, 1,
        "OBSERVED {marked} cache marks on a served call with an intent; EXPECTED 1 (the conversation's last block: the request has no tool and no system text)"
    );

    // m5: the same call with no intent carries none.
    let reply = infer(&daemon.socket, &encode(&call("list files"))).await;
    assert_eq!(reply.status, 200);
    assert_eq!(daemon.upstream.len(), 2);
    let plain = cache_marks_in(&daemon.upstream.get(1).body);
    assert_eq!(
        plain, 0,
        "OBSERVED {plain} cache marks on a call with no intent"
    );

    // m3: the first attempt is refused for capacity and the call is replayed
    // on the other account.
    let reply = infer(
        &daemon.socket,
        &encode(&with_cache_intent(call(OVERLOADED_ONCE))),
    )
    .await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        daemon.upstream.len(),
        4,
        "the refused call was not replayed: the provider saw {} attempts in all",
        daemon.upstream.len()
    );
    let attempts = (
        cache_marks_in(&daemon.upstream.get(2).body),
        cache_marks_in(&daemon.upstream.get(3).body),
    );
    assert_eq!(
        attempts,
        (1, 0),
        "OBSERVED (first attempt, replay) cache marks {attempts:?}; EXPECTED (1, 0)"
    );
}

/// VIBE-4059 (THR-FR-31; the port's rule: "A call Throttle does not admit for
/// capacity is `InferenceError::Capacity`: an admission refusal, answered with
/// HTTP 503 and never 429"): a refusal the in-process serve pipeline's own
/// ingress makes after the operation is in custody, with no provider attempt,
/// is the port's capacity answer, carrying the ingress Retry-After. The
/// ingress's parse deadline is set to 1 ms and the call's prompt is about 7 MiB
/// of newlines (14 MiB escaped), far slower to parse, so the pipeline refuses
/// `ingress_parse_timeout` (as the ingress manifest's own parse-deadline test
/// does). Before, it reached the engine as `Failed { upstream_status_503 }`,
/// with the Retry-After dropped.
#[tokio::test]
async fn a_local_ingress_refusal_after_custody_is_the_capacity_answer() {
    let daemon = start_daemon_with(|config| {
        config.server.ingress.inline_parse_max_bytes = 1024;
        config.server.ingress.parse_workers = 1;
        config.server.ingress.parse_queue = 1;
        config.server.ingress.parse_timeout_ms = 1;
        config.server.ingress.retry_after_secs = 7;
    })
    .await;
    // One user message of 48 text parts of 150 KiB of newlines each (a text
    // part holds at most 160 KiB, a message at most 64 parts): about 7 MiB
    // of text, twice that once escaped, far slower to parse than 1 ms.
    let part = "\n".repeat(150 * 1024);
    let parts = (0..48)
        .map(|_| Part::Text {
            text: Content::new(&part).unwrap(),
        })
        .collect();
    let call = request(
        daemon.revision,
        sonnet(),
        vec![message(PromptRole::User, parts)],
        None,
    );
    let reply = infer(&daemon.socket, &encode(&call)).await;
    assert_eq!(
        daemon.upstream.len(),
        0,
        "the ingress refused before any provider attempt"
    );
    let error: Result<hv_contracts::ports::inference::InferenceError, _> =
        serde_json::from_slice(&reply.body);
    assert!(
        reply.status == 503
            && matches!(
                error,
                Ok(hv_contracts::ports::inference::InferenceError::Capacity {
                    cause: hv_contracts::ports::inference::CapacityCause::Concurrency,
                    retry_after_ms: Some(7_000),
                    ..
                })
            ),
        "OBSERVED status {} and body {} for a local ingress refusal after custody; EXPECTED HTTP 503 \
         and the port's Capacity answer, cause concurrency, with retry_after_ms 7000",
        reply.status,
        String::from_utf8_lossy(&reply.body[..reply.body.len().min(400)])
    );
    assert!(
        reply.head.contains("retry-after: 7\r\n"),
        "OBSERVED the head {:?}; EXPECTED the ingress Retry-After, 7",
        reply.head
    );
}
