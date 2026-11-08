//! Bounded pre-content inspection of an Anthropic Messages event stream
//! (BEY-7179, Throttle 0.6.58 WP-1 step 2; absorbs BEY-7044).
//!
//! A `200` event stream can still fail before it carries any content: the
//! provider sends `message_start`, then an `overloaded_error` or `api_error`
//! event, or the connection resets before the first content block. The
//! client has seen nothing yet, so the serve loop may replace such an attempt
//! with a fresh dispatch — but only after this inspection has classified the
//! complete prefix, and only within strict bounds:
//!
//! * at most [`PREFIX_BYTES`] bytes, [`PREFIX_CHUNKS`] chunks and
//!   [`PREFIX_WAIT`] of the stream are held before a decision, and never
//!   longer than the `wait` the serve loop passes: what is left of the
//!   request's shared timeout budget above its re-dispatch floor;
//! * the only events a replayable prefix may contain are `ping`, one
//!   `message_start` whose content is empty, and one terminal `error` event
//!   typed `overloaded_error` or `api_error` followed by a clean end of
//!   stream; or the transport fails after only those metadata events;
//! * anything else — a content block, a tool block, `message_delta`,
//!   `message_stop`, an unknown or malformed event, an SSE field this parser
//!   does not own, a conflict after the error, a truncated event, or a bound —
//!   commits the original stream unchanged and disables proxy replay for the
//!   request.
//!
//! The inspector never writes a byte of its own: a committed stream is the
//! retained prefix followed by the rest of the provider stream, exactly as
//! received, and no `message_stop` is ever synthesized. Replay eligibility of
//! the REQUEST (no provider-executed or unknown tools, a held or prepaid
//! money authority) and the attempt and elapsed-time ceilings belong to the
//! serve loop, which also owns the per-request replay cap [`MAX_REPLAYS`].

use axum::{body::Body, response::Response};
use bytes::Bytes;
use futures_util::StreamExt;
use std::time::Duration;

/// Proxy replays one request may make after pre-content failures (a reset
/// before headers, an upstream 500/502/503/504, or a failed event-stream
/// prefix). They consume the request's shared `max_upstream_attempts` and
/// request-timeout budget; they are never an extra allowance.
pub(crate) const MAX_REPLAYS: usize = 2;
/// The most of an event stream held back before the replay decision.
pub(crate) const PREFIX_BYTES: usize = 32 * 1024;
/// The longest an event stream is held back before the replay decision; the
/// serve loop's remaining request budget can only shorten it ([`inspect`]).
pub(crate) const PREFIX_WAIT: Duration = Duration::from_secs(5);
/// The most body chunks held back before the replay decision.
pub(crate) const PREFIX_CHUNKS: usize = 4_096;

/// Why an inspected attempt failed before it carried any content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PreContentFailure {
    /// A complete `error` event typed `overloaded_error`, then a clean end.
    Overloaded,
    /// A complete `error` event typed `api_error`, then a clean end.
    ServerError,
    /// The upstream body failed (reset, truncation) after only complete
    /// metadata events, with no error event.
    TransportCut,
}

impl PreContentFailure {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Overloaded => "overloaded_error",
            Self::ServerError => "api_error",
            Self::TransportCut => "transport_cut",
        }
    }

    /// The provider answered with a typed server-side error event: an
    /// upstream 5xx for the Errors aggregate.
    pub(crate) const fn is_provider_error(self) -> bool {
        matches!(self, Self::Overloaded | Self::ServerError)
    }

    /// The request-log semantic terminal of the replaced attempt. A
    /// transport cut has none.
    pub(crate) const fn semantic_terminal(self) -> crate::quota::SseSemanticTerminal {
        use crate::quota::{ResponseFailureCode, SseSemanticTerminal};
        match self {
            Self::Overloaded => {
                SseSemanticTerminal::Failed(ResponseFailureCode::ServerIsOverloaded)
            }
            Self::ServerError => SseSemanticTerminal::Failed(ResponseFailureCode::ServerError),
            Self::TransportCut => SseSemanticTerminal::Absent,
        }
    }
}

/// The result of inspecting one attempt's event-stream prefix.
pub(crate) struct Inspection {
    /// The original response: every retained chunk (including a transport
    /// error item) followed by the unread remainder of the provider stream.
    /// Returned unchanged whether or not the caller replays.
    pub(crate) response: Response,
    /// `Some` only for a complete pre-content failure the caller may replay.
    pub(crate) failure: Option<PreContentFailure>,
    /// Time spent holding the prefix; it consumes the request's shared budget.
    pub(crate) elapsed: Duration,
}

#[derive(Default)]
struct Prefix {
    line: Vec<u8>,
    data: Vec<u8>,
    event: Option<Vec<u8>>,
    started: bool,
    failure: Option<PreContentFailure>,
}

impl Prefix {
    /// False means commit now: the bytes so far are not a replayable prefix.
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
                // An SSE comment has no semantic effect; its bytes are retained.
            } else if let Some(value) = line.strip_prefix(b"data:") {
                self.data
                    .extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
                self.data.push(b'\n');
            } else if let Some(value) = line.strip_prefix(b"event:") {
                if self.event.is_some() {
                    return false;
                }
                self.event = Some(value.strip_prefix(b" ").unwrap_or(value).to_vec());
            } else {
                // `id:`, `retry:` or an unknown field: not ours to judge.
                return false;
            }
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
        let Some(kind) = value.get("type").and_then(serde_json::Value::as_str) else {
            return false;
        };
        if self
            .event
            .take()
            .is_some_and(|event| event != kind.as_bytes())
            || self.failure.is_some()
        {
            // A named event that disagrees with its type, or anything at all
            // after the terminal error, is ambiguous evidence.
            return false;
        }
        match kind {
            "ping" => true,
            "message_start" => {
                // One start, carrying no content of its own. Its usage is
                // input-side metadata, never output or settlement evidence.
                let empty_content = value.get("message").is_some_and(|message| {
                    message.is_object()
                        && message
                            .get("content")
                            .is_none_or(|content| content.as_array().is_some_and(Vec::is_empty))
                });
                if self.started || !empty_content {
                    return false;
                }
                self.started = true;
                true
            }
            "error" => {
                let failure = match value
                    .pointer("/error/type")
                    .and_then(serde_json::Value::as_str)
                {
                    Some("overloaded_error") => PreContentFailure::Overloaded,
                    Some("api_error") => PreContentFailure::ServerError,
                    // Rate-limit, request, permission, timeout and unknown
                    // error types are not replayed by the proxy.
                    _ => return false,
                };
                self.failure = Some(failure);
                true
            }
            // Content, tool activity, the message delta or stop, and every
            // unknown event commit the stream.
            _ => false,
        }
    }

    /// Every byte so far belongs to a complete event.
    fn complete(&self) -> bool {
        self.line.is_empty() && self.data.is_empty() && self.event.is_none()
    }
}

/// Inspect one attempt's event-stream prefix within the production bounds,
/// holding it for at most `wait`, itself capped at [`PREFIX_WAIT`]. The serve
/// loop passes what is left of the request's shared timeout budget above the
/// re-dispatch floor, so a hold never delays the client's response headers
/// past the configured request timeout and ends while a replay could still
/// follow.
pub(crate) async fn inspect(response: Response, wait: Duration) -> Inspection {
    inspect_with_bounds(response, PREFIX_BYTES, PREFIX_CHUNKS, wait.min(PREFIX_WAIT)).await
}

async fn inspect_with_bounds(
    response: Response,
    byte_limit: usize,
    chunk_limit: usize,
    wait: Duration,
) -> Inspection {
    let started = tokio::time::Instant::now();
    let deadline = started + wait;
    let (parts, body) = response.into_parts();
    let mut stream = body.into_data_stream();
    let mut retained = Vec::<Result<Bytes, axum::Error>>::new();
    let mut prefix = Prefix::default();
    let mut size = 0usize;
    let mut chunks = 0usize;
    let failure = loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                chunks += 1;
                size = size.saturating_add(chunk.len());
                // A bound reached commits without parsing the chunk.
                let replayable = size <= byte_limit && chunks <= chunk_limit && prefix.feed(&chunk);
                if !chunk.is_empty() {
                    retained.push(Ok(chunk));
                }
                if !replayable {
                    break None;
                }
            }
            Ok(Some(Err(error))) => {
                // A cut after only complete metadata events carried nothing a
                // client could act on. A cut inside an event, or after the
                // error event, is ambiguous and is committed.
                let cut = prefix.failure.is_none() && prefix.complete();
                retained.push(Err(error));
                break cut.then_some(PreContentFailure::TransportCut);
            }
            Ok(None) => break prefix.failure.filter(|_| prefix.complete()),
            Err(_) => break None,
        }
    };
    let body = Body::from_stream(futures_util::stream::iter(retained).chain(stream));
    Inspection {
        response: Response::from_parts(parts, body),
        failure,
        elapsed: started.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n";
    const PING: &str = "event: ping\ndata: {\"type\": \"ping\"}\n\n";
    const OVERLOADED: &str = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n";
    const API_ERROR: &str = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"Internal server error\"}}\n\n";
    const TEXT: &str = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n";
    const TOOL: &str = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read\",\"input\":{}}}\n\n";
    const STOP: &str = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

    fn body_of(chunks: Vec<Result<Bytes, std::io::Error>>) -> Response {
        Response::new(Body::from_stream(futures_util::stream::iter(chunks)))
    }

    fn ok(text: &str) -> Result<Bytes, std::io::Error> {
        Ok(Bytes::copy_from_slice(text.as_bytes()))
    }

    fn reset() -> Result<Bytes, std::io::Error> {
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "synthetic reset",
        ))
    }

    /// Drain a committed body: its bytes, and whether it ended in an error.
    async fn drain(response: Response) -> (Vec<u8>, bool) {
        let mut stream = response.into_body().into_data_stream();
        let mut bytes = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => bytes.extend_from_slice(&chunk),
                Err(_) => return (bytes, true),
            }
        }
        (bytes, false)
    }

    #[tokio::test]
    async fn a_complete_pre_content_error_event_is_a_replayable_failure() {
        for (error, expected) in [
            (OVERLOADED, PreContentFailure::Overloaded),
            (API_ERROR, PreContentFailure::ServerError),
        ] {
            for wire in [
                error.to_owned(),
                format!("{START}{error}"),
                format!("{START}{PING}{error}"),
                format!("{PING}{START}: keepalive\n\n{error}"),
                format!("{START}{error}").replace('\n', "\r\n"),
            ] {
                let inspection = inspect(body_of(vec![ok(&wire)]), PREFIX_WAIT).await;
                assert_eq!(inspection.failure, Some(expected), "{wire}");
                // Even a replayable verdict hands back the original bytes.
                assert_eq!(drain(inspection.response).await, (wire.into_bytes(), false));
            }
            // Split across chunks at every boundary.
            let wire = format!("{START}{PING}{error}");
            for split in 1..wire.len() {
                let (head, tail) = wire.split_at(split);
                let inspection = inspect(body_of(vec![ok(head), ok(tail)]), PREFIX_WAIT).await;
                assert_eq!(inspection.failure, Some(expected), "split at {split}");
            }
        }
    }

    #[tokio::test]
    async fn a_cut_after_only_metadata_is_a_replayable_failure() {
        for chunks in [
            vec![reset()],
            vec![ok(START), reset()],
            vec![ok(START), ok(PING), reset()],
        ] {
            let inspection = inspect(body_of(chunks), PREFIX_WAIT).await;
            assert_eq!(inspection.failure, Some(PreContentFailure::TransportCut));
            let (_, errored) = drain(inspection.response).await;
            assert!(errored, "the original error item is retained");
        }
    }

    /// Each row is ambiguous or carries content: the stream is committed
    /// byte-identically and nothing may be replayed. Sabotage: accepting any
    /// one of them as a pre-content failure turns its row red.
    #[tokio::test]
    async fn content_unknown_malformed_or_ambiguous_prefixes_are_committed_unchanged() {
        let rows = [
            ("text block then overload", format!("{START}{TEXT}{OVERLOADED}")),
            ("tool block then overload", format!("{START}{TOOL}{OVERLOADED}")),
            ("message stop", format!("{START}{STOP}")),
            (
                "message delta",
                format!("{START}event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"end_turn\"}},\"usage\":{{\"output_tokens\":0}}}}\n\n{OVERLOADED}"),
            ),
            (
                "unknown event",
                format!("{START}event: future_event\ndata: {{\"type\":\"future_event\"}}\n\n{OVERLOADED}"),
            ),
            ("malformed json", format!("{START}data: {{not json\n\n{OVERLOADED}")),
            ("missing type", format!("{START}data: {{\"error\":{{}}}}\n\n")),
            (
                "event name disagrees with type",
                format!("{START}event: ping\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"overloaded_error\"}}}}\n\n"),
            ),
            ("unowned sse field", format!("id: 7\n{START}{OVERLOADED}")),
            ("second start", format!("{START}{START}{OVERLOADED}")),
            (
                "start carrying content",
                format!("event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"x\"}}]}}}}\n\n{OVERLOADED}"),
            ),
            ("conflict after the error", format!("{START}{OVERLOADED}{API_ERROR}")),
            ("ping after the error", format!("{START}{OVERLOADED}{PING}")),
            (
                "rate limit error",
                format!("{START}event: error\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"rate_limit_error\"}}}}\n\n"),
            ),
            (
                "timeout error",
                format!("{START}event: error\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"timeout_error\"}}}}\n\n"),
            ),
            (
                "untyped error",
                format!("{START}event: error\ndata: {{\"type\":\"error\",\"error\":{{\"message\":\"x\"}}}}\n\n"),
            ),
            ("truncated error event", format!("{START}{}", OVERLOADED.trim_end())),
            ("start without error, clean end", START.to_owned()),
            ("empty stream", String::new()),
        ];
        for (label, wire) in rows {
            let inspection = inspect(body_of(vec![ok(&wire)]), PREFIX_WAIT).await;
            assert_eq!(inspection.failure, None, "{label}");
            assert_eq!(
                drain(inspection.response).await,
                (wire.into_bytes(), false),
                "{label}: committed byte-identically"
            );
        }
    }

    /// A cut inside an event or after the error event is ambiguous partial
    /// terminal evidence: committed with its error item, never replayed.
    #[tokio::test]
    async fn a_cut_inside_an_event_or_after_the_error_is_committed() {
        for chunks in [
            vec![
                ok(START),
                ok("event: error\ndata: {\"type\":\"err"),
                reset(),
            ],
            vec![ok(START), ok(OVERLOADED), reset()],
            vec![ok(START), ok(TEXT), reset()],
        ] {
            let inspection = inspect(body_of(chunks), PREFIX_WAIT).await;
            assert_eq!(inspection.failure, None);
            let (_, errored) = drain(inspection.response).await;
            assert!(errored, "the cut still reaches the client");
        }
    }

    /// Each bound flushes the original prefix and disables replay even when the
    /// stream would later prove to be a pre-content overload. Sabotage:
    /// lifting any bound turns its leg red.
    #[tokio::test]
    async fn every_prefix_bound_commits_the_original_stream() {
        // Bytes: a comment padding the prefix past the byte bound.
        let padding = format!(": {}\n\n", "p".repeat(PREFIX_BYTES));
        let wire = format!("{START}{padding}{OVERLOADED}");
        let inspection = inspect(body_of(vec![ok(&wire)]), PREFIX_WAIT).await;
        assert_eq!(inspection.failure, None, "byte bound");
        assert_eq!(drain(inspection.response).await, (wire.into_bytes(), false));
        // The control: the same failure inside the byte bound is replayable.
        let small = format!("{START}: {}\n\n{OVERLOADED}", "p".repeat(1024));
        let inspection = inspect(body_of(vec![ok(&small)]), PREFIX_WAIT).await;
        assert_eq!(inspection.failure, Some(PreContentFailure::Overloaded));

        // Chunks: more comment chunks than the chunk bound.
        let mut chunks = vec![ok(START)];
        chunks.extend((0..PREFIX_CHUNKS).map(|_| ok(":\n")));
        chunks.push(ok(OVERLOADED));
        let inspection = inspect(body_of(chunks), PREFIX_WAIT).await;
        assert_eq!(inspection.failure, None, "chunk bound");
        let mut chunks = vec![ok(START)];
        chunks.extend((0..PREFIX_CHUNKS - 2).map(|_| ok(":\n")));
        chunks.push(ok(OVERLOADED));
        let inspection = inspect(body_of(chunks), PREFIX_WAIT).await;
        assert_eq!(
            inspection.failure,
            Some(PreContentFailure::Overloaded),
            "exactly the chunk bound is still inspected"
        );
    }

    /// The time bound: a prefix that has not decided within the wait is
    /// committed, and its later bytes still reach the client in order.
    #[tokio::test(start_paused = true)]
    async fn the_time_bound_commits_a_slow_prefix() {
        let stream = async_stream::stream! {
            yield ok(START);
            tokio::time::sleep(PREFIX_WAIT + Duration::from_millis(1)).await;
            yield ok(OVERLOADED);
        };
        let inspection = inspect(Response::new(Body::from_stream(stream)), PREFIX_WAIT).await;
        assert_eq!(inspection.failure, None);
        assert!(inspection.elapsed >= PREFIX_WAIT);
        assert_eq!(
            drain(inspection.response).await,
            (format!("{START}{OVERLOADED}").into_bytes(), false)
        );
    }

    /// The serve loop's budget cap (BEY-7179 WP-1 steps 2 and 6): a `wait`
    /// shorter than [`PREFIX_WAIT`] commits a slow prefix at that wait, its
    /// later bytes still reaching the client in order; a longer one is still
    /// capped at [`PREFIX_WAIT`]. Sabotage: ignoring `wait` (the fixed 5 s
    /// hold of the first candidate) holds the first leg for 5 s; dropping
    /// the cap holds the second for 15 s.
    #[tokio::test(start_paused = true)]
    async fn a_shorter_wait_commits_a_slow_prefix_at_that_wait() {
        let slow = || {
            Response::new(Body::from_stream(async_stream::stream! {
                yield ok(START);
                tokio::time::sleep(PREFIX_WAIT * 4).await;
                yield ok(OVERLOADED);
            }))
        };
        let wait = Duration::from_millis(1_500);
        let inspection = inspect(slow(), wait).await;
        assert_eq!(inspection.failure, None);
        assert!(
            inspection.elapsed >= wait && inspection.elapsed < PREFIX_WAIT,
            "held for the given wait, not the inspector's own bound: {:?}",
            inspection.elapsed
        );
        assert_eq!(
            drain(inspection.response).await,
            (format!("{START}{OVERLOADED}").into_bytes(), false)
        );

        let inspection = inspect(slow(), PREFIX_WAIT * 3).await;
        assert_eq!(inspection.failure, None);
        assert!(
            inspection.elapsed >= PREFIX_WAIT && inspection.elapsed < PREFIX_WAIT * 2,
            "never held past PREFIX_WAIT: {:?}",
            inspection.elapsed
        );

        // A zero wait holds nothing back that has not already arrived.
        let inspection = inspect(slow(), Duration::ZERO).await;
        assert_eq!(inspection.failure, None);
        assert!(inspection.elapsed < wait, "{:?}", inspection.elapsed);
    }

    #[test]
    fn replaced_attempt_vocabulary_is_typed() {
        use crate::quota::{ResponseFailureCode, SseSemanticTerminal};
        assert_eq!(
            PreContentFailure::Overloaded.semantic_terminal(),
            SseSemanticTerminal::Failed(ResponseFailureCode::ServerIsOverloaded)
        );
        assert_eq!(
            PreContentFailure::ServerError.semantic_terminal(),
            SseSemanticTerminal::Failed(ResponseFailureCode::ServerError)
        );
        assert_eq!(
            PreContentFailure::TransportCut.semantic_terminal(),
            SseSemanticTerminal::Absent
        );
        assert!(PreContentFailure::Overloaded.is_provider_error());
        assert!(PreContentFailure::ServerError.is_provider_error());
        assert!(!PreContentFailure::TransportCut.is_provider_error());
        assert_eq!(MAX_REPLAYS, 2);
        assert_eq!(PREFIX_BYTES, 32 * 1024);
        assert_eq!(PREFIX_CHUNKS, 4_096);
        assert_eq!(PREFIX_WAIT, Duration::from_secs(5));
    }
}
