//! Bounded inspection before committing a native Codex response to its client.
//!
//! Startup metadata can precede an HTTP-200 capacity refusal. Only a complete
//! refusal with no output/tool activity is replayable. Unknown events, malformed
//! input, partial terminals, read errors and either inspection bound preserve
//! the original response. No retry owns bytes already delivered to a client.

use axum::{body::Body, response::Response};
use bytes::Bytes;
use futures_util::StreamExt;
use std::time::Duration;

use crate::quota::{ErrorEventCode, ResponseFailureCode};

pub(crate) const MAX_RETRIES: usize = 2;
pub(crate) const MAX_PARKED: usize = 32;
// Real Codex coding requests routinely exceed 1 MiB. The request body is
// already fully buffered upstream (the `[server.ingress]` manifest's
// `max_body_bytes`, charged in `ingress_manifest`), so replaying re-sends
// held bytes with no extra buffering; the hosted-tool gate below and the
// runtime-wide 32-owner bound still fence side effects and amplification. A
// 1 MiB cap excluded essentially all real traffic from the retry (DEF-700).
pub(crate) const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// The most bytes of ONE event with no name the inspection holds. An event
/// that carries no `event:` line has no kind until its data has parsed, so
/// it may be output; it is held this far and no further.
const PREFIX_BYTES: usize = 32 * 1024;
/// The most bytes of prefix the inspection holds in all (FLE-438 member 3).
/// The provider repeats the response object, with the request's instructions
/// and tools in it, in `response.created`, in `response.in_progress` and in
/// `response.failed`: a failure before output is about three such objects of
/// stream, far over [`PREFIX_BYTES`], with no output in it. Only kinds the
/// inspection holds are ever counted against this bound: any other kind
/// commits on its name ([`HELD_KINDS`]). The prefix is kept in memory for
/// the replay, the chunks and the text of the event being read, so the cost
/// of the bound is about twice its value for each stream held at once.
///
/// The value is the donor's final one (bw-tools b677662c632a, FLE-438), set
/// without measured relay figures. A count showing streams handed on at this
/// bound before any output would move it.
const PREAMBLE_PREFIX_BYTES: usize = 512 * 1024;
const PREFIX_WAIT: Duration = Duration::from_secs(5);
const PREFIX_CHUNKS: usize = 4_096;

/// The event kinds the inspection holds: the two preamble kinds, which carry
/// no output, and the two that say a failure. An event that names itself as
/// any other kind is handed on at its name, before its data arrives.
const HELD_KINDS: [&str; 4] = [
    "response.created",
    "response.in_progress",
    "error",
    "response.failed",
];

/// Hosted tools can have external effects before visible output. Only local
/// function/custom tools (executed by the client after output) are replayable.
///
/// Every supported declaration location is inspected (BEY-7181 C2): the
/// top-level `tools` array, Responses Lite `input[]` items of type
/// `additional_tools` (Codex 0.166.0 `ResponseItem::AdditionalTools`, which
/// carries the declarations while the top-level `tools` is omitted) and loaded
/// `tool_search_output` items. A `namespace` declaration is local only when
/// every nested tool is `function` or `custom`. Malformed, hosted,
/// unrecognized or ambiguous declarations — including any other input item
/// that carries a `tools` member, or an `input` that is neither a string nor
/// an array of objects — make the request ineligible. The absence of a
/// top-level `tools` array is never proof of safety.
pub(crate) fn request_is_replayable(value: Option<&serde_json::Value>, bytes: usize) -> bool {
    if bytes > MAX_REQUEST_BYTES {
        return false;
    }
    let Some(request) = value.and_then(serde_json::Value::as_object) else {
        return false;
    };
    if request
        .get("tools")
        .is_some_and(|tools| !declarations_are_local(tools))
    {
        return false;
    }
    match request.get("input") {
        None | Some(serde_json::Value::String(_)) => true,
        Some(serde_json::Value::Array(items)) => items.iter().all(input_item_is_replayable),
        Some(_) => false,
    }
}

/// One `input[]` item: a recognized declaration item must carry an array of
/// local tools; any other item must not carry declarations at all.
fn input_item_is_replayable(item: &serde_json::Value) -> bool {
    let Some(item) = item.as_object() else {
        return false;
    };
    match item.get("type").and_then(serde_json::Value::as_str) {
        Some("additional_tools" | "tool_search_output") => {
            item.get("tools").is_some_and(declarations_are_local)
        }
        _ => !item.contains_key("tools"),
    }
}

/// An array of tool declarations that only the client can execute.
fn declarations_are_local(tools: &serde_json::Value) -> bool {
    tools
        .as_array()
        .is_some_and(|tools| tools.iter().all(|tool| tool_is_local(tool, true)))
}

fn tool_is_local(tool: &serde_json::Value, namespace_allowed: bool) -> bool {
    match tool.get("type").and_then(serde_json::Value::as_str) {
        Some("function" | "custom") => true,
        Some("namespace") if namespace_allowed => tool
            .get("tools")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|nested| nested.iter().all(|tool| tool_is_local(tool, false))),
        _ => false,
    }
}

/// Longest provider `Retry-After` honoured exactly as an account bench for a
/// non-exhausted Codex 429 (BEY-7181 WP-3 step 3). A shorter hint is never
/// cut to the local burst clamp, so a 120 s provider prohibition is not
/// retried against the same account after 15-30 s. A longer hint on a
/// non-exhausted window contradicts the account's own window evidence (the
/// 2026-07-16 24 h hint replayed by `incident_replay`), so the burst clamp
/// keeps that account in rotation; an exhausted window still cools to its
/// provider reset.
pub(crate) const PROVIDER_BACKOFF_HONOUR_MAX_MS: u64 = 10 * 60 * 1_000;

/// The provider-owned minimum account bench carried by a Codex 429, in any of
/// the three Retry-After forms, when it is within
/// [`PROVIDER_BACKOFF_HONOUR_MAX_MS`].
pub(crate) fn provider_backoff_floor_ms(headers: &http::HeaderMap, now_ms: u64) -> Option<u64> {
    retry_after_ms(headers, now_ms)
        .filter(|delay| (1..=PROVIDER_BACKOFF_HONOUR_MAX_MS).contains(delay))
}

/// Preserve both standard Retry-After forms and the provider millisecond
/// extension. A date is reduced against the same checked wall-clock domain
/// as the request's absolute deadline; it is never silently treated as zero.
pub(crate) fn retry_after_ms(headers: &http::HeaderMap, now_ms: u64) -> Option<u64> {
    if let Some(ms) = headers
        .get("retry-after-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Some(ms);
    }
    let value = headers.get("retry-after")?.to_str().ok()?;
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(seconds.saturating_mul(1_000));
    }
    let timestamp = httpdate::parse_http_date(value)
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let deadline = u64::try_from(timestamp.as_millis()).ok()?;
    Some(deadline.saturating_sub(now_ms))
}

/// Backoff is independent of account selection and never resets on rotation.
/// Jitter is derived from the request UUID, not a shared synchronized timer.
pub(crate) fn backoff_ms(retries: usize, request_id: &str) -> u64 {
    let jitter = request_id
        .bytes()
        .fold(0u64, |n, b| n.wrapping_mul(31).wrapping_add(u64::from(b)))
        % 1_000;
    (1_000u64 << retries.min(MAX_RETRIES)) + jitter
}

/// Lane bus T3: what an inspected attempt that carried a lane block may call
/// a rejection (a complete pre-output refusal the block may have caused).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LaneMode {
    /// Not a lane-shaped attempt: the original verdicts only.
    #[default]
    Off,
    /// A replayable request: any NON-capacity code (for example
    /// `context_length_exceeded`) before output is a rejection.
    AnyCode,
    /// A request with hosted tools (not replayable): ONLY
    /// `context_length_exceeded`, which the provider raises before anything
    /// executes, is a rejection. Capacity codes keep their verdict, which the
    /// caller must never replay for such a request (it commits the stream
    /// and only uses the verdict to know the stream produced no output).
    ContextOnly,
}

/// The one pre-execution refusal a non-replayable shaped attempt may retry.
const CONTEXT_LENGTH_EXCEEDED: &str = "context_length_exceeded";

#[derive(Default)]
struct Prefix {
    line: Vec<u8>,
    data: Vec<u8>,
    event: Option<Vec<u8>>,
    failure: Option<ResponseFailureCode>,
    terminal_failure: bool,
    /// Lane bus T3 mode (an attempt that carried a lane block): a refusal
    /// [`LaneMode`] admits before output is buffered to EOF as a rejection
    /// instead of committing the stream, because the block may have caused
    /// it.
    lane: LaneMode,
    rejected: bool,
}

/// The replay view of a standalone `error` event. Only a capacity code is a
/// replay candidate; a typed model, billing or policy code (BEY-7181) is
/// terminal for the client and commits exactly like an unknown code.
fn replay_error_event_code(value: &serde_json::Value) -> ErrorEventCode {
    match crate::quota::error_event_code(value) {
        ErrorEventCode::Typed(code) if !code.is_replay_candidate() => ErrorEventCode::Unknown,
        other => other,
    }
}

/// The present code of a standalone `error` event (`error.code`, or a
/// top-level `code` when the event has no `error` member).
fn raw_error_event_code(value: &serde_json::Value) -> Option<&str> {
    match value.get("error") {
        Some(error) => error.get("code").and_then(|code| code.as_str()),
        None => value.get("code").and_then(|code| code.as_str()),
    }
}

impl Prefix {
    /// Whether this inspection may call a present non-capacity `code` a
    /// lane rejection.
    fn lane_rejects(&self, code: Option<&str>) -> bool {
        match self.lane {
            LaneMode::Off => false,
            LaneMode::AnyCode => true,
            LaneMode::ContextOnly => code == Some(CONTEXT_LENGTH_EXCEEDED),
        }
    }

    /// False means commit immediately. In particular, seeing even an output
    /// item with no text commits: it could initiate a tool operation.
    fn feed(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            if byte != b'\n' {
                self.line.push(byte);
                continue;
            }
            let mut line = std::mem::take(&mut self.line);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                if !self.finish_event() {
                    return false;
                }
            } else if line.starts_with(b":") {
                // SSE comments have no semantic effect; retain their wire bytes.
            } else if let Some(value) = line.strip_prefix(b"data:") {
                self.data
                    .extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
                self.data.push(b'\n');
            } else if let Some(value) = line.strip_prefix(b"event:") {
                if self.event.is_some() {
                    return false;
                }
                let name = value.strip_prefix(b" ").unwrap_or(value);
                // An event that names itself as a kind the inspection does
                // not hold is handed on here, at its name: its data may be
                // output of any size and is never buffered to its end.
                if !HELD_KINDS.iter().any(|held| held.as_bytes() == name) {
                    return false;
                }
                self.event = Some(name.to_vec());
            } else {
                return false;
            }
        }
        // An event with no name so far may be of any kind: it is held for at
        // most the small bound of its own data, the line being read counted.
        if self.event.is_none() && self.data.len() + self.line.len() > PREFIX_BYTES {
            return false;
        }
        true
    }

    fn finish_event(&mut self) -> bool {
        if self.data.is_empty() {
            return self.event.take().is_none();
        }
        let data = std::mem::take(&mut self.data);
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&data) else {
            return false;
        };
        let Some(kind) = value.get("type").and_then(|v| v.as_str()) else {
            return false;
        };
        if self
            .event
            .take()
            .is_some_and(|event| event != kind.as_bytes())
            || self.terminal_failure
        {
            return false;
        }
        // Never discard a response object containing output or evidence that
        // output was generated, even if an event claims it is only metadata.
        if let Some(response) = value.get("response") {
            if !response.is_object()
                || response
                    .get("output")
                    .is_some_and(|output| output.as_array().is_none_or(|items| !items.is_empty()))
                || response
                    .pointer("/usage/output_tokens")
                    .is_some_and(|tokens| tokens.as_u64() != Some(0))
            {
                return false;
            }
        }
        match kind {
            "response.created" | "response.in_progress" => self.failure.is_none() && !self.rejected,
            // A complete typed error-only stream is also a provider refusal.
            // An absent code is skipped so `response.failed` decides; a present
            // unknown or malformed code commits the stream, as the usage scanner
            // keeps it `Failed(Other)`. Keep buffering to EOF: any later output,
            // conflict, truncation or bound still returns the original bytes
            // without replay (DEF-700, DEF-2109).
            "error" => match replay_error_event_code(&value) {
                ErrorEventCode::Typed(code) if self.failure.is_none() && !self.rejected => {
                    self.failure = Some(code);
                    true
                }
                ErrorEventCode::Absent => true,
                // Lane mode: a present non-capacity code the mode admits is
                // the provider refusing this (shaped) request before output.
                ErrorEventCode::Unknown
                    if self.failure.is_none()
                        && self.lane_rejects(raw_error_event_code(&value)) =>
                {
                    self.rejected = true;
                    true
                }
                ErrorEventCode::Typed(_) | ErrorEventCode::Unknown => false,
            },
            "response.failed" => {
                if value.pointer("/response/status").and_then(|v| v.as_str()) != Some("failed") {
                    return false;
                }
                let code = value
                    .pointer("/response/error/code")
                    .and_then(|v| v.as_str());
                let capacity = code
                    .and_then(ResponseFailureCode::from_code)
                    .filter(|code| code.is_replay_candidate());
                if capacity.is_none() {
                    // Lane mode: a present non-capacity code the mode admits
                    // is the provider refusing this (shaped) request before
                    // output; anything else commits.
                    if code.is_some() && self.failure.is_none() && self.lane_rejects(code) {
                        self.rejected = true;
                        self.terminal_failure = true;
                        return true;
                    }
                    return false;
                }
                let failure = capacity;
                if self.rejected || (self.failure.is_some() && self.failure != failure) {
                    return false;
                }
                self.failure = failure;
                self.terminal_failure = true;
                true
            }
            _ => false,
        }
    }

    fn complete(&self) -> bool {
        self.line.is_empty() && self.data.is_empty() && self.event.is_none()
    }

    fn complete_failure(&self) -> Option<ResponseFailureCode> {
        self.complete().then_some(self.failure).flatten()
    }

    fn complete_rejection(&self) -> bool {
        self.complete() && self.rejected && self.failure.is_none()
    }
}

/// The early verdict of an inspected native Codex stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EarlyTerminal {
    /// A complete capacity/transient refusal before output (replayable).
    Failure(ResponseFailureCode),
    /// Lane mode only: a complete refusal before output with any other code.
    Rejected,
}

pub(crate) async fn inspect(response: Response) -> (Response, Option<ResponseFailureCode>) {
    inspect_with_bounds(response, PREAMBLE_PREFIX_BYTES, PREFIX_WAIT).await
}

/// Lane bus T3: [`inspect`] for a streamed `/responses` attempt that carried
/// a lane block. Same bounds and the same capacity verdicts, and additionally
/// [`EarlyTerminal::Rejected`] for a complete pre-output failure whose code
/// is not a capacity code: any such code (`context_length_exceeded`, an
/// invalid-request code) for a `replayable` request; ONLY
/// `context_length_exceeded` for a request with hosted tools (not
/// replayable, which default Codex requests are because they carry
/// `web_search`), because the provider refuses an oversized input before
/// anything executes, so no hosted tool ran. Every other stream of such a
/// request is committed exactly as it would be uninspected; the caller never
/// replays it for a capacity verdict, which then only says the stream ended
/// before any output. The block may have caused a rejection, so the caller
/// retries once with the canonical bytes instead of handing the client a
/// refusal its request did not earn, and never marks the messages delivered.
pub(crate) async fn inspect_shaped(
    response: Response,
    replayable: bool,
) -> (Response, Option<EarlyTerminal>) {
    let lane = if replayable {
        LaneMode::AnyCode
    } else {
        LaneMode::ContextOnly
    };
    inspect_prefix(response, PREAMBLE_PREFIX_BYTES, PREFIX_WAIT, lane).await
}

async fn inspect_with_bounds(
    response: Response,
    byte_limit: usize,
    wait: Duration,
) -> (Response, Option<ResponseFailureCode>) {
    let (response, terminal) = inspect_prefix(response, byte_limit, wait, LaneMode::Off).await;
    let failure = match terminal {
        Some(EarlyTerminal::Failure(code)) => Some(code),
        Some(EarlyTerminal::Rejected) | None => None,
    };
    (response, failure)
}

async fn inspect_prefix(
    response: Response,
    byte_limit: usize,
    wait: Duration,
    lane: LaneMode,
) -> (Response, Option<EarlyTerminal>) {
    let (parts, body) = response.into_parts();
    let mut stream = body.into_data_stream();
    let mut retained = Vec::<Result<Bytes, axum::Error>>::new();
    let mut prefix = Prefix {
        lane,
        ..Prefix::default()
    };
    let mut size = 0usize;
    let mut chunks = 0usize;
    let deadline = tokio::time::Instant::now() + wait;
    let failure = loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                chunks += 1;
                size = size.saturating_add(chunk.len());
                let safe = size <= byte_limit && chunks < PREFIX_CHUNKS && prefix.feed(&chunk);
                if !chunk.is_empty() {
                    retained.push(Ok(chunk));
                }
                if !safe {
                    break None;
                }
            }
            Ok(Some(Err(error))) => {
                retained.push(Err(error));
                break None;
            }
            Ok(None) => {
                break match prefix.complete_failure() {
                    Some(code) => Some(EarlyTerminal::Failure(code)),
                    None => prefix
                        .complete_rejection()
                        .then_some(EarlyTerminal::Rejected),
                }
            }
            Err(_) => break None,
        }
    };
    let body = Body::from_stream(futures_util::stream::iter(retained).chain(stream));
    (Response::from_parts(parts, body), failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: &str = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\",\"output\":[]}}\n\n";
    const FAILURE: &str = "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[],\"error\":{\"code\":\"server_is_overloaded\"}}}\n\n";
    // The REAL provider stream emits a top-level `event: error` (type "error",
    // no `response` object) immediately before `response.failed`. The original
    // DEF-687 fixtures omitted it, so the parser's "commit on any unrecognized
    // event" rule bailed on it and the SSE replay never fired in production for
    // ANY code. This models the observed shape.
    const REAL_ERROR: &str = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"server_error\",\"code\":\"server_error\",\"message\":\"An error occurred while processing your request.\",\"param\":null},\"sequence_number\":2}\n\n";

    #[tokio::test]
    async fn codex_capacity_standalone_error_is_replayable_without_output() {
        for (code, expected) in [
            (
                "server_is_overloaded",
                ResponseFailureCode::ServerIsOverloaded,
            ),
            ("slow_down", ResponseFailureCode::SlowDown),
            ("server_error", ResponseFailureCode::ServerError),
        ] {
            for event in [
                serde_json::json!({"type":"error","error":{"code":code}}),
                serde_json::json!({"type":"error","code":code}),
            ] {
                let wire = format!("{START}event: error\ndata: {event}\n\n");
                let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
                assert_eq!(failure, Some(expected), "{wire}");
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap(),
                    wire
                );
            }
        }
    }

    #[tokio::test]
    async fn codex_capacity_error_with_output_conflict_or_unknown_never_replays() {
        let capacity_error = REAL_ERROR.replace("server_error", "server_is_overloaded");
        for wire in [
            format!("{START}{capacity_error}data: {{\"type\":\"response.output_text.delta\",\"delta\":\"text\"}}\n\n"),
            format!("{START}{capacity_error}{}", FAILURE.replace("server_is_overloaded", "invalid_request")),
            format!("{START}{capacity_error}{}", FAILURE.replace("server_is_overloaded", "server_error")),
            format!("{START}{}", REAL_ERROR.replace("server_error", "invalid_request")),
            format!(
                "{START}{}{FAILURE}",
                REAL_ERROR.replace("server_error", "invalid_request")
            ),
            format!("{START}{}", capacity_error.trim_end()),
        ] {
            let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
            assert_eq!(failure, None, "{wire}");
            assert_eq!(axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap(), wire);
        }
    }

    /// DEF-2109: an `error` whose machine code is absent (missing or `null`) is
    /// skipped so `response.failed` decides, exactly as the usage scanner
    /// refines it. A present unknown or malformed code still commits the stream.
    #[tokio::test]
    async fn codex_absent_code_leading_error_defers_to_response_failed() {
        let overloaded = Some(ResponseFailureCode::ServerIsOverloaded);
        let typed = REAL_ERROR.replace("server_error", "server_is_overloaded");
        let unknown = REAL_ERROR.replace("server_error", "invalid_request");
        for error in [
            REAL_ERROR.replace("\"code\":\"server_error\"", "\"code\":null"),
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"x\"}}\n\n".to_owned(),
            "event: error\ndata: {\"type\":\"error\"}\n\n".to_owned(),
        ] {
            for (wire, expected) in [
                (format!("{START}{error}{FAILURE}"), overloaded),
                (format!("{START}{typed}{error}"), overloaded),
                (format!("{START}{error}"), None),
                (error.clone(), None),
                (format!("{START}{error}{unknown}{FAILURE}"), None),
            ] {
                let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
                assert_eq!(failure, expected, "{wire}");
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap(),
                    wire
                );
            }
        }
        let malformed = "event: error\ndata: {\"type\":\"error\",\"error\":\"boom\"}\n\n";
        let wire = format!("{START}{malformed}{FAILURE}");
        let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
        assert_eq!(failure, None, "{wire}");
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
    }

    #[tokio::test]
    async fn production_shape_server_error_through_leading_error_event_is_replayable() {
        let failed = FAILURE.replace("server_is_overloaded", "server_error");
        let wire = format!("{START}{REAL_ERROR}{failed}");
        let (response, code) = inspect(Response::new(Body::from(wire.clone()))).await;
        assert_eq!(code, Some(ResponseFailureCode::ServerError));
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
    }

    #[tokio::test]
    async fn production_shape_overload_through_leading_error_event_is_replayable() {
        // DEF-687 regression: the leading `error` event previously made even the
        // overload replay inert in production. It must now replay.
        let real_overload_error = REAL_ERROR.replace("server_error", "server_is_overloaded");
        let wire = format!("{START}{real_overload_error}{FAILURE}");
        let (response, code) = inspect(Response::new(Body::from(wire.clone()))).await;
        assert_eq!(code, Some(ResponseFailureCode::ServerIsOverloaded));
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
    }

    #[tokio::test]
    async fn fragmented_startup_then_overload_is_replayable_and_bytes_are_retained() {
        let wire = format!("{START}{FAILURE}").replace('\n', "\r\n");
        let chunks = wire
            .as_bytes()
            .iter()
            .map(|b| Ok::<_, std::io::Error>(Bytes::copy_from_slice(&[*b])))
            .collect::<Vec<_>>();
        let response = Response::new(Body::from_stream(futures_util::stream::iter(chunks)));
        let (response, failure) = inspect(response).await;
        assert_eq!(failure, Some(ResponseFailureCode::ServerIsOverloaded));
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
    }

    #[tokio::test]
    async fn fragmented_startup_then_server_error_is_replayable_and_bytes_are_retained() {
        // A backend-wide HTTP-200 `server_error` before any output is exactly as
        // replayable as an overload code: no client bytes are committed, so the
        // whole preamble may be dropped and the request re-forwarded.
        let failure = FAILURE.replace("server_is_overloaded", "server_error");
        let wire = format!("{START}{failure}");
        let chunks = wire
            .as_bytes()
            .iter()
            .map(|b| Ok::<_, std::io::Error>(Bytes::copy_from_slice(&[*b])))
            .collect::<Vec<_>>();
        let response = Response::new(Body::from_stream(futures_util::stream::iter(chunks)));
        let (response, failure) = inspect(response).await;
        assert_eq!(failure, Some(ResponseFailureCode::ServerError));
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
    }

    #[tokio::test]
    async fn output_tools_unknown_malformed_and_partial_terminals_never_replay() {
        for wire in [
            format!("{START}data: {{\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}}\n\n{FAILURE}"),
            format!("{START}data: {{\"type\":\"response.output_item.added\",\"item\":{{\"type\":\"function_call\"}}}}\n\n{FAILURE}"),
            format!("{START}data: {{\"type\":\"future.event\"}}\n\n{FAILURE}"),
            format!("{START}data: not-json\n\n{FAILURE}"),
            format!("{START}{}", FAILURE.trim_end()),
            FAILURE.replace("server_is_overloaded", "invalid_request"),
            FAILURE.replace("\"output\":[]", "\"output\":[{\"type\":\"function_call\"}]"),
            FAILURE.replace("\"output\":[]", "\"usage\":{\"output_tokens\":1}"),
            format!("{FAILURE}data: {{\"type\":\"response.output_text.delta\"}}\n\n"),
        ] {
            let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
            assert_eq!(failure, None, "{wire}");
            assert_eq!(axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap(), wire);
        }
    }

    #[tokio::test]
    async fn oversized_prefix_and_transport_error_preserve_the_original_response() {
        let wire = format!("{START}{FAILURE}");
        let (response, failure) =
            inspect_with_bounds(Response::new(Body::from(wire.clone())), 8, PREFIX_WAIT).await;
        assert_eq!(failure, None);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
        let stream = futures_util::stream::iter([
            Ok(Bytes::from_static(FAILURE.as_bytes())),
            Err(std::io::Error::other("broken stream")),
        ]);
        let (response, failure) = inspect(Response::new(Body::from_stream(stream))).await;
        assert_eq!(failure, None);
        assert!(axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn slow_startup_flushes_at_the_bound_without_waiting_for_terminal() {
        let stream = futures_util::stream::once(async {
            Ok::<_, std::io::Error>(Bytes::from_static(START.as_bytes()))
        })
        .chain(futures_util::stream::pending());
        let started = tokio::time::Instant::now();
        let wait = Duration::from_millis(10);
        let (response, failure) =
            inspect_with_bounds(Response::new(Body::from_stream(stream)), PREFIX_BYTES, wait).await;
        assert_eq!(failure, None);
        assert!(started.elapsed() >= wait);
        let mut stream = response.into_body().into_data_stream();
        assert_eq!(stream.next().await.unwrap().unwrap(), START);
    }

    #[test]
    fn retry_after_preserves_dates_seconds_and_millisecond_precedence() {
        let now = 1_000_000;
        let mut headers = http::HeaderMap::new();
        assert_eq!(retry_after_ms(&headers, now), None);
        headers.insert(
            "retry-after",
            "Thu, 01 Jan 1970 00:16:45 GMT".parse().unwrap(),
        );
        assert_eq!(retry_after_ms(&headers, now), Some(5_000));
        assert_eq!(retry_after_ms(&headers, now + 6_000), Some(0));
        headers.insert("retry-after", "120".parse().unwrap());
        assert_eq!(retry_after_ms(&headers, now), Some(120_000));
        headers.insert("retry-after-ms", "1500".parse().unwrap());
        assert_eq!(retry_after_ms(&headers, now), Some(1_500));
    }

    /// BEY-7181: a provider prohibition within the honour bound is kept in
    /// every Retry-After form (seconds, HTTP date, millisecond extension) and
    /// never cut to the local burst clamp; zero and implausible hints are not
    /// floors.
    #[test]
    fn provider_backoff_floor_keeps_all_three_forms_within_the_honour_bound() {
        let now = 1_000_000;
        for (name, value, expected) in [
            ("retry-after", "120", Some(120_000)),
            (
                "retry-after",
                "Thu, 01 Jan 1970 00:18:40 GMT",
                Some(120_000),
            ),
            ("retry-after-ms", "120000", Some(120_000)),
            ("retry-after", "600", Some(PROVIDER_BACKOFF_HONOUR_MAX_MS)),
            ("retry-after", "601", None),
            ("retry-after", "86400", None),
            ("retry-after", "0", None),
            ("retry-after", "soon", None),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert(name, value.parse().unwrap());
            assert_eq!(
                provider_backoff_floor_ms(&headers, now),
                expected,
                "{name}: {value}"
            );
        }
        assert_eq!(
            provider_backoff_floor_ms(&http::HeaderMap::new(), now),
            None
        );
    }

    /// BEY-7181 C2 detector: Codex 0.166.0 Responses Lite moves declarations
    /// into `input[]` `additional_tools` and omits the top-level `tools`. The
    /// predecessor predicate inspected only the top level and called these
    /// requests replayable; every nested hosted, unknown or malformed form
    /// must now be ineligible.
    #[test]
    fn nested_tool_declarations_are_inspected_before_replay() {
        use serde_json::json;
        let lite = |tools: serde_json::Value| {
            json!({"input":[
                {"type":"additional_tools","role":"developer","tools":tools},
                {"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}
            ]})
        };
        for value in [
            lite(json!([{"type":"web_search"}])),
            lite(json!([{"type":"function"},{"type":"image_generation"}])),
            lite(json!([{"type":"tool_search","execution":"client"}])),
            lite(json!([{"type":"namespace","name":"web","tools":[{"type":"web_search"}]}])),
            lite(json!([{"type":"namespace","name":"web"}])),
            lite(
                json!([{"type":"namespace","name":"a","tools":[{"type":"namespace","tools":[]}]}]),
            ),
            lite(json!([{}])),
            lite(json!({"type":"function"})),
            lite(serde_json::Value::Null),
            json!({"input":[{"type":"additional_tools","role":"developer"}]}),
            json!({"input":[{"type":"tool_search_output","execution":"client","tools":[{"type":"mcp"}]}]}),
            json!({"input":[{"type":"future_declarations","tools":[{"type":"function"}]}]}),
            json!({"input":[{"role":"developer","tools":[{"type":"function"}]}]}),
            json!({"input":["bare string item"]}),
            json!({"input":{"type":"additional_tools","tools":[]}}),
            json!({"tools":[{"type":"function"}],"input":[{"type":"additional_tools","tools":[{"type":"web_search"}]}]}),
        ] {
            assert!(!request_is_replayable(Some(&value), 1), "{value}");
        }
        for value in [
            json!({"input":"hi"}),
            lite(json!([])),
            lite(json!([{"type":"function","name":"exec"},{"type":"custom","name":"apply_patch"}])),
            lite(json!([{"type":"namespace","name":"mcp__fs","tools":[
                {"type":"function","name":"read"},{"type":"custom","name":"write"}
            ]}])),
            json!({"input":[{"type":"tool_search_output","execution":"client","tools":[{"type":"function","name":"loaded"}]}]}),
            json!({"input":[{"type":"message","role":"user","content":"hi"},{"type":"function_call_output","call_id":"c","output":"ok"}]}),
        ] {
            assert!(request_is_replayable(Some(&value), 1), "{value}");
        }
    }

    /// BEY-7181: the new capacity codes may replay; model, billing and policy
    /// codes are terminal for the client and always commit unchanged.
    #[tokio::test]
    async fn only_capacity_codes_from_codex_0166_enter_replay() {
        for (code, replay) in [
            ("rate_limit_exceeded", true),
            ("policy_capacity_unavailable", true),
            ("model_not_found", false),
            ("credit_balance_exhausted", false),
            ("flex_unavailable", false),
        ] {
            for wire in [
                format!("{START}{}", FAILURE.replace("server_is_overloaded", code)),
                format!("{START}{}", REAL_ERROR.replace("server_error", code)),
                format!(
                    "{START}{}{}",
                    REAL_ERROR.replace("server_error", code),
                    FAILURE.replace("server_is_overloaded", code)
                ),
            ] {
                let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
                let expected = replay
                    .then(|| ResponseFailureCode::from_code(code))
                    .flatten();
                assert_eq!(failure, expected, "{wire}");
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap(),
                    wire
                );
            }
        }
    }

    #[test]
    fn backoff_increases_and_jitter_does_not_erase_the_floor() {
        for id in ["first-request", "second-request", "third-request"] {
            assert!((1_000..2_000).contains(&backoff_ms(0, id)));
            assert!((2_000..3_000).contains(&backoff_ms(1, id)));
        }
        assert_ne!(
            backoff_ms(0, "first-request"),
            backoff_ms(0, "second-request")
        );
    }

    #[test]
    fn realistic_multi_megabyte_local_tool_request_is_replayable() {
        // Real Codex coding requests routinely exceed 1 MiB (large context and
        // history). With only local function/custom tools they carry no
        // pre-output side effects, so a preamble failure must still be
        // replayable — otherwise the uncommitted-startup retry never covers the
        // real traffic it exists for (measured 2026-09-16: >1 MiB requests were
        // committed to the client, never retried).
        let req = serde_json::json!({"tools":[{"type":"function"}]});
        assert!(request_is_replayable(Some(&req), 8 * 1024 * 1024));
        assert!(request_is_replayable(Some(&req), 4 * 1024 * 1024));
    }

    #[test]
    fn hosted_tools_and_large_requests_cannot_enter_automatic_replay() {
        use serde_json::json;
        for value in [
            json!({}),
            json!({"tools":[]}),
            json!({"tools":[{"type":"function"},{"type":"custom"}]}),
        ] {
            assert!(request_is_replayable(Some(&value), MAX_REQUEST_BYTES));
            assert!(!request_is_replayable(Some(&value), MAX_REQUEST_BYTES + 1));
        }
        for value in [
            json!({"tools":[{"type":"web_search"}]}),
            json!({"tools":[{"type":"mcp"}]}),
            json!({"tools":[{}]}),
            json!({"tools":null}),
        ] {
            assert!(!request_is_replayable(Some(&value), 1));
        }
        assert!(!request_is_replayable(None, 0));
    }

    /// Lane bus T3: a shaped attempt's complete pre-output refusal with a
    /// non-capacity code (the block may have pushed the request past the
    /// context window) is `Rejected`, so the serve loop retries once with the
    /// canonical bytes and never marks the messages delivered. Unshaped
    /// attempts keep the original verdict (`None`: commit the stream), and a
    /// capacity code keeps its capacity verdict in either mode.
    #[tokio::test]
    async fn a_shaped_attempts_pre_output_rejection_is_reported_only_in_lane_mode() {
        let context = FAILURE.replace("server_is_overloaded", "context_length_exceeded");
        let context_error = REAL_ERROR.replace("server_error", "context_length_exceeded");
        for wire in [
            format!("{START}{context}"),
            format!("{START}{context_error}"),
            format!("{START}{context_error}{context}"),
        ] {
            for replayable in [true, false] {
                let (_, lane) =
                    inspect_shaped(Response::new(Body::from(wire.clone())), replayable).await;
                assert_eq!(
                    lane,
                    Some(EarlyTerminal::Rejected),
                    "replayable={replayable}: {wire}"
                );
            }
            let (response, plain) = inspect(Response::new(Body::from(wire.clone()))).await;
            assert_eq!(plain, None, "unshaped attempts commit as before: {wire}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(body, wire.as_bytes(), "the original bytes are retained");
        }
        let (_, capacity) =
            inspect_shaped(Response::new(Body::from(format!("{START}{FAILURE}"))), true).await;
        assert_eq!(
            capacity,
            Some(EarlyTerminal::Failure(
                ResponseFailureCode::ServerIsOverloaded
            ))
        );
        const OUTPUT: &str = "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"message\"}}\n\n";
        for wire in [
            format!("{START}{OUTPUT}{context}"),
            format!("{START}{context}{OUTPUT}"),
            format!("{START}{context}{FAILURE}"),
        ] {
            for replayable in [true, false] {
                let (_, lane) =
                    inspect_shaped(Response::new(Body::from(wire.clone())), replayable).await;
                assert_eq!(
                    lane, None,
                    "output or a conflicting terminal commits: {wire}"
                );
            }
        }
    }

    /// A shaped attempt of a request with hosted tools (default Codex sends
    /// `web_search`, so it is not replayable) is inspected too, but ONLY a
    /// complete pre-output `context_length_exceeded` (refused before anything
    /// executes) is a rejection; any other non-capacity code commits the
    /// original bytes with no verdict. A capacity code keeps its verdict in
    /// both modes (the caller never replays a non-replayable request; the
    /// verdict only says the stream produced no output).
    #[tokio::test]
    async fn a_non_replayable_shaped_attempt_is_rejected_only_for_a_context_overflow() {
        let invalid = FAILURE.replace("server_is_overloaded", "invalid_prompt");
        let invalid_error = REAL_ERROR.replace("server_error", "invalid_prompt");
        for wire in [
            format!("{START}{invalid}"),
            format!("{START}{invalid_error}{invalid}"),
        ] {
            let (response, verdict) =
                inspect_shaped(Response::new(Body::from(wire.clone())), false).await;
            assert_eq!(verdict, None, "committed: {wire}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(body, wire.as_bytes(), "the original bytes are retained");
            let (_, replayable) =
                inspect_shaped(Response::new(Body::from(wire.clone())), true).await;
            assert_eq!(
                replayable,
                Some(EarlyTerminal::Rejected),
                "control: a replayable request rejects any non-capacity code: {wire}"
            );
        }
        for (wire, code) in [
            (
                format!("{START}{FAILURE}"),
                ResponseFailureCode::ServerIsOverloaded,
            ),
            (
                format!("{START}{REAL_ERROR}"),
                ResponseFailureCode::ServerError,
            ),
        ] {
            for replayable in [true, false] {
                let (_, verdict) =
                    inspect_shaped(Response::new(Body::from(wire.clone())), replayable).await;
                assert_eq!(
                    verdict,
                    Some(EarlyTerminal::Failure(code)),
                    "replayable={replayable}: {wire}"
                );
            }
        }
    }

    #[tokio::test]
    async fn unbounded_empty_chunks_do_not_spin_or_hide_the_inspection_bound() {
        let stream = futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(Bytes::new()));
        let (response, failure) = inspect(Response::new(Body::from_stream(stream))).await;
        assert_eq!(failure, None);
        drop(response);
    }

    /// One preamble event of `kind` whose response object is padded to about
    /// `bytes`: the provider repeats the request's instructions and tools in
    /// `response.created` and again in `response.in_progress`.
    fn padded_preamble(kind: &str, bytes: usize) -> String {
        format!(
            "event: {kind}\ndata: {{\"type\":\"{kind}\",\"response\":{{\"status\":\"in_progress\",\"instructions\":\"{}\",\"output\":[]}}}}\n\n",
            "i".repeat(bytes)
        )
    }

    /// A capacity failure before output, with its response object padded the
    /// same way: the provider's `response.failed` carries the object too.
    fn padded_failure(bytes: usize) -> String {
        format!(
            "event: response.failed\ndata: {{\"type\":\"response.failed\",\"response\":{{\"status\":\"failed\",\"instructions\":\"{}\",\"output\":[],\"error\":{{\"code\":\"server_is_overloaded\"}}}}}}\n\n",
            "i".repeat(bytes)
        )
    }

    /// FLE-438 member 3 (the twin of bw-tools' COMMIT-POINT-3). The
    /// provider's preamble repeats the request's instructions and tools:
    /// `response.created` and `response.in_progress` each carry the response
    /// object, and so does `response.failed`. Three such events of about
    /// 40 KiB each are 120 KiB of stream with no output in it, and a capacity
    /// failure behind them is as replayable as one behind a short preamble:
    /// no byte has reached the client. The control is the same preamble
    /// followed by output: it is handed on, every byte kept.
    #[tokio::test]
    async fn a_preamble_larger_than_the_small_bound_then_a_capacity_failure_is_replayable() {
        const OBJECT: usize = 40 * 1024;
        let preamble = format!(
            "{}{}",
            padded_preamble("response.created", OBJECT),
            padded_preamble("response.in_progress", OBJECT)
        );
        assert!(
            preamble.len() > 2 * PREFIX_BYTES,
            "the fixture is the large one it claims"
        );
        let overload = REAL_ERROR.replace("server_error", "server_is_overloaded");
        let wire = format!("{preamble}{overload}{}", padded_failure(OBJECT));

        // Whole, and in chunks of about a kilobyte as a socket delivers it.
        let whole = Body::from(wire.clone());
        let chunked = Body::from_stream(futures_util::stream::iter(
            wire.as_bytes()
                .chunks(1024)
                .map(|chunk| Ok::<_, std::io::Error>(Bytes::copy_from_slice(chunk)))
                .collect::<Vec<_>>(),
        ));
        for (delivery, body) in [("whole", whole), ("in chunks", chunked)] {
            let (response, failure) = inspect(Response::new(body)).await;
            assert_eq!(
                failure,
                Some(ResponseFailureCode::ServerIsOverloaded),
                "OBSERVED the verdict for a 120 KiB preamble and failure delivered {delivery}; \
                 EXPECTED the capacity failure read to the stream's end"
            );
            assert_eq!(
                axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap(),
                wire,
                "every byte is retained for a caller that does not replay ({delivery})"
            );
        }

        // The control: output behind the same preamble commits.
        let delta = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"text\"}\n\n";
        let wire = format!("{preamble}{delta}{}", padded_failure(OBJECT));
        let (response, failure) = inspect(Response::new(Body::from(wire.clone()))).await;
        assert_eq!(
            failure, None,
            "output behind a large preamble is never replayed"
        );
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
            wire
        );
    }

    /// The inspection of a lane-shaped attempt holds the same large preamble:
    /// the serve path has two entries to the inspection, and each takes the
    /// bound of the whole prefix. A capacity failure behind a preamble larger
    /// than the small bound is the capacity verdict in lane mode too, for a
    /// replayable request and for one with hosted tools.
    #[tokio::test]
    async fn a_lane_shaped_attempt_holds_the_same_large_preamble() {
        const OBJECT: usize = 40 * 1024;
        let overload = REAL_ERROR.replace("server_error", "server_is_overloaded");
        let wire = format!(
            "{}{}{overload}{}",
            padded_preamble("response.created", OBJECT),
            padded_preamble("response.in_progress", OBJECT),
            padded_failure(OBJECT)
        );
        assert!(wire.len() > 3 * PREFIX_BYTES);
        for replayable in [true, false] {
            let (response, verdict) =
                inspect_shaped(Response::new(Body::from(wire.clone())), replayable).await;
            assert_eq!(
                verdict,
                Some(EarlyTerminal::Failure(
                    ResponseFailureCode::ServerIsOverloaded
                )),
                "OBSERVED the verdict in lane mode, replayable={replayable}; EXPECTED the \
                 capacity failure read to the stream's end"
            );
            assert_eq!(
                axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap(),
                wire,
                "every byte is retained (replayable={replayable})"
            );
        }
    }

    /// An event that names itself, by its `event:` line, as a kind the
    /// inspection does not hold is handed on at its name: the inspection
    /// does not wait for the event's data, which may be output of any size.
    /// The stream here goes silent right after the name; with a wait bound
    /// of ten seconds the inspection answers at once.
    #[tokio::test]
    async fn an_event_named_as_a_kind_the_inspection_does_not_hold_commits_on_its_name() {
        for name in ["response.output_text.delta", "codex.something_new"] {
            let head = format!("{START}event: {name}\n");
            let stream =
                futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(head.clone()))])
                    .chain(futures_util::stream::pending());
            let started = tokio::time::Instant::now();
            let (response, failure) = inspect_with_bounds(
                Response::new(Body::from_stream(stream)),
                PREFIX_BYTES,
                Duration::from_secs(10),
            )
            .await;
            assert_eq!(failure, None);
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "OBSERVED the inspection held an event named {name} for {:?}; EXPECTED the \
                 commit on its name, before the wait bound",
                started.elapsed()
            );
            let mut stream = response.into_body().into_data_stream();
            assert_eq!(stream.next().await.unwrap().unwrap(), head);
        }
    }

    /// An event with no `event:` line has no name until its data has parsed,
    /// so it could be output. It is held for at most the small bound of its
    /// own data, whatever the bound on the whole prefix: a stream that sends
    /// more than that of one unnamed event is handed on, every byte kept.
    #[tokio::test]
    async fn an_event_with_no_name_is_held_for_at_most_the_small_bound_of_its_own_data() {
        let unnamed = format!(
            "data: {{\"type\":\"response.output_text.delta\",\"delta\":\"{}",
            "t".repeat(PREFIX_BYTES + 1024)
        );
        let head = format!("{START}{unnamed}\n");
        let stream =
            futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(head.clone()))])
                .chain(futures_util::stream::pending());
        let started = tokio::time::Instant::now();
        let (response, failure) = inspect_with_bounds(
            Response::new(Body::from_stream(stream)),
            16 * PREFIX_BYTES,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(failure, None);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "OBSERVED the inspection held one unnamed event past the small bound for {:?} under \
             a whole-prefix bound sixteen times as large; EXPECTED the commit on that event's \
             own size, before the wait bound",
            started.elapsed()
        );
        let mut stream = response.into_body().into_data_stream();
        assert_eq!(stream.next().await.unwrap().unwrap(), head);
    }
}
