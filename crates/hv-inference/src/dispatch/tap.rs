//! A byte-transparent response tap with a cheap stream-line prefilter.

/// Known token counts only; `Unknown` must never be treated as zero usage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UsageFacts {
    /// No authoritative usage observation exists.
    #[default]
    Unknown,
    /// Provider-reported counts; an absent cache count remains unknown.
    Known {
        /// Input tokens reported by the provider.
        input_tokens: u64,
        /// Output tokens reported by the provider.
        output_tokens: u64,
        /// Cache-read input tokens, when reported.
        cache_read_tokens: Option<u64>,
        /// Cache-creation input tokens, when reported.
        cache_creation_tokens: Option<u64>,
    },
}

/// Provider stream markers observed by the scanner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamMarker {
    /// Anthropic's first message event.
    MessageStart,
    /// Anthropic's output usage event.
    MessageDelta,
    /// Anthropic's terminal message event.
    MessageStop,
    /// OpenAI Responses' successful terminal event.
    ResponseCompleted,
    /// OpenAI Responses' incomplete terminal event.
    ResponseIncomplete,
    /// OpenAI Responses' failed terminal event.
    ResponseFailed,
    /// The provider sent a generic error event.
    Error,
    /// OpenAI-compatible streams use this sentinel after their last frame.
    Done,
}

/// Cache classes observed in a stream's usage snapshots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheClasses {
    /// The provider reported cache-read input tokens.
    pub read: bool,
    /// The provider reported cache-creation input tokens.
    pub creation: bool,
}

/// Terminal evidence only; an absent marker is not a successful completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalEvent {
    /// A provider success marker was observed.
    Complete,
    /// The wire ended with a generic `[DONE]` sentinel without a provider
    /// completion verdict.
    StreamEnd,
    /// A provider error marker was observed.
    UpstreamError,
    /// The client cancelled.
    ClientGone,
    /// Transport ended without a definitive provider marker.
    UnexpectedEnd,
    /// The configured stream limit stopped forwarding.
    BodyLimit,
    /// The stream deadline elapsed.
    Deadline,
}

/// Stream observations contain no response content; the tap never rewrites payload bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamFacts {
    /// Bytes forwarded to the client, including committed content.
    pub forwarded_bytes: u64,
    /// Whether content crossed the replay boundary.
    pub committed: bool,
    /// Latest authoritative usage, otherwise unknown.
    pub usage: UsageFacts,
    /// Terminal evidence, if observed.
    pub terminal: Option<TerminalEvent>,
    /// The first provider marker observed in this stream.
    pub first_event: Option<StreamMarker>,
    /// The marker that ended the provider stream, when one was observed.
    pub end_event: Option<StreamMarker>,
    /// Cache classes reported by authoritative usage snapshots.
    pub cache_classes: CacheClasses,
    /// Number of complete lines that passed the marker prefilter.
    pub marked_lines: u64,
    /// Number of lines sent to the JSON parser.
    pub parsed_lines: u64,
}

/// Bytes and facts produced by one scanner input call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOutput {
    /// The exact input bytes, in the original order.
    pub bytes: Vec<u8>,
    /// Facts observed through this call, including earlier calls.
    pub facts: StreamFacts,
}

/// A synchronous scanner that keeps only the current incomplete frame.
///
/// The scanner performs no I/O, asynchronous work, clock reads, or credential
/// handling. It never retains a prompt or response body. The caller owns the
/// returned byte copy and may forward it immediately.
#[derive(Clone, Debug, Default)]
pub struct StreamScanner {
    pending: Vec<u8>,
    facts: StreamFacts,
    event: Option<StreamMarker>,
    finished: bool,
}

impl StreamScanner {
    /// Creates an empty scanner whose facts are all unknown or absent.
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans one transport chunk and returns every byte unchanged.
    ///
    /// Only complete lines are inspected. A line is parsed only after its
    /// cheap byte prefilter finds a usage or terminal marker.
    pub fn scan(&mut self, chunk: &[u8]) -> ScanOutput {
        if !self.finished {
            self.facts.forwarded_bytes = self
                .facts
                .forwarded_bytes
                .saturating_add(chunk.len() as u64);
            self.facts.committed |= !chunk.is_empty();
            self.pending.extend_from_slice(chunk);
            self.drain_lines();
        }
        ScanOutput {
            bytes: chunk.to_vec(),
            facts: self.facts.clone(),
        }
    }

    /// Feeds one chunk and returns the unchanged bytes and cumulative facts.
    pub fn push(&mut self, chunk: &[u8]) -> ScanOutput {
        self.scan(chunk)
    }

    /// Finishes the stream and parses one final line without a newline.
    ///
    /// A missing provider terminal becomes [`TerminalEvent::UnexpectedEnd`].
    pub fn finish(&mut self) -> StreamFacts {
        if self.finished {
            return self.facts.clone();
        }
        self.finished = true;
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.consume_line(&line);
        }
        if self.facts.terminal.is_none() {
            self.facts.terminal = Some(TerminalEvent::UnexpectedEnd);
        }
        self.facts.clone()
    }

    /// Returns the cumulative facts without changing scanner state.
    pub fn facts(&self) -> &StreamFacts {
        &self.facts
    }

    /// Returns the number of lines that passed the byte prefilter.
    pub fn marked_lines(&self) -> u64 {
        self.facts.marked_lines
    }

    /// Returns the number of lines that reached JSON parsing.
    pub fn parsed_lines(&self) -> u64 {
        self.facts.parsed_lines
    }

    fn drain_lines(&mut self) {
        while let Some(index) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line = self.pending.drain(..=index).collect::<Vec<_>>();
            self.consume_line(&line);
        }
    }

    fn consume_line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(name) = line.strip_prefix(b"event: ") {
            self.event = event_marker(name);
            self.record_first(self.event);
            return;
        }
        if !prefilter(line) {
            return;
        }
        self.facts.marked_lines = self.facts.marked_lines.saturating_add(1);
        self.facts.parsed_lines = self.facts.parsed_lines.saturating_add(1);
        if line == b"data: [DONE]" || line == b"[DONE]" {
            self.record_terminal(StreamMarker::Done, TerminalEvent::StreamEnd);
            return;
        }
        let payload = line.strip_prefix(b"data: ").unwrap_or(line);
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
            return;
        };
        self.consume_value(&value);
        self.event = None;
    }

    fn consume_value(&mut self, value: &serde_json::Value) {
        let kind = value.get("type").and_then(serde_json::Value::as_str);
        let marker = match kind {
            Some("message_start") => Some(StreamMarker::MessageStart),
            Some("message_delta") => Some(StreamMarker::MessageDelta),
            Some("message_stop") => Some(StreamMarker::MessageStop),
            Some("response.completed") => Some(StreamMarker::ResponseCompleted),
            Some("response.incomplete") => Some(StreamMarker::ResponseIncomplete),
            Some("response.failed") => Some(StreamMarker::ResponseFailed),
            Some("error") => Some(StreamMarker::Error),
            _ => self.event,
        };
        self.record_first(marker);
        if let Some(marker) = marker {
            match marker {
                StreamMarker::MessageStop | StreamMarker::ResponseCompleted => {
                    self.record_terminal(marker, TerminalEvent::Complete)
                }
                StreamMarker::ResponseIncomplete
                | StreamMarker::ResponseFailed
                | StreamMarker::Error => self.record_terminal(marker, TerminalEvent::UpstreamError),
                _ => {}
            }
            if matches!(
                marker,
                StreamMarker::ResponseIncomplete | StreamMarker::ResponseFailed
            ) {
                self.facts.usage = UsageFacts::Unknown;
            }
        }

        let usage = value
            .pointer("/message/usage")
            .or_else(|| value.pointer("/response/usage"))
            .or_else(|| value.get("usage"));
        let Some(usage) = usage.and_then(serde_json::Value::as_object) else {
            return;
        };
        let (input, cache_read_from_prompt) = prompt_usage_components(usage);
        let output = first_u64(usage, &["output_tokens", "completion_tokens"]);
        let cache_read = first_u64(usage, &["cache_read_input_tokens"]).or(cache_read_from_prompt);
        let cache_creation = first_u64(
            usage,
            &["cache_creation_input_tokens", "cache_creation_tokens"],
        );
        if cache_read.is_some() {
            self.facts.cache_classes.read = true;
        }
        if cache_creation.is_some() {
            self.facts.cache_classes.creation = true;
        }
        if input.is_some() || output.is_some() || cache_read.is_some() || cache_creation.is_some() {
            let previous = match self.facts.usage {
                UsageFacts::Known {
                    input_tokens,
                    output_tokens,
                    cache_read_tokens,
                    cache_creation_tokens,
                } => (
                    input_tokens,
                    output_tokens,
                    cache_read_tokens,
                    cache_creation_tokens,
                ),
                UsageFacts::Unknown => (0, 0, None, None),
            };
            let (input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens) =
                match marker {
                    // message_delta's output_tokens is the cumulative total so
                    // far, never an increment (CQ-01, VIBE-3143).
                    Some(StreamMarker::MessageDelta) => (
                        previous.0,
                        output
                            .map(|value| previous.1.max(value))
                            .unwrap_or(previous.1),
                        previous.2,
                        previous.3,
                    ),
                    Some(StreamMarker::MessageStart) => (
                        input
                            .map(|value| previous.0.saturating_add(value))
                            .unwrap_or(previous.0),
                        output.unwrap_or(previous.1).max(previous.1),
                        cache_read
                            .map(|value| previous.2.unwrap_or(0).saturating_add(value))
                            .or(previous.2),
                        cache_creation
                            .map(|value| previous.3.unwrap_or(0).saturating_add(value))
                            .or(previous.3),
                    ),
                    _ => (
                        input.unwrap_or(previous.0).max(previous.0),
                        output.unwrap_or(previous.1).max(previous.1),
                        cache_read
                            .map(|value| previous.2.map_or(value, |old| old.max(value)))
                            .or(previous.2),
                        cache_creation
                            .map(|value| previous.3.map_or(value, |old| old.max(value)))
                            .or(previous.3),
                    ),
                };
            self.facts.usage = UsageFacts::Known {
                input_tokens,
                output_tokens,
                cache_read_tokens,
                cache_creation_tokens,
            };
        }
    }

    fn record_first(&mut self, marker: Option<StreamMarker>) {
        if self.facts.first_event.is_none() {
            self.facts.first_event = marker;
        }
    }

    fn record_terminal(&mut self, marker: StreamMarker, terminal: TerminalEvent) {
        let replace = match self.facts.terminal {
            None => true,
            Some(TerminalEvent::Complete) => matches!(terminal, TerminalEvent::UpstreamError),
            Some(TerminalEvent::StreamEnd) => {
                matches!(
                    terminal,
                    TerminalEvent::Complete | TerminalEvent::UpstreamError
                )
            }
            Some(TerminalEvent::UpstreamError) => false,
            Some(_) => false,
        };
        if replace {
            self.facts.end_event = Some(marker);
            self.facts.terminal = Some(terminal);
        }
    }
}

fn event_marker(name: &[u8]) -> Option<StreamMarker> {
    match name {
        b"message_start" => Some(StreamMarker::MessageStart),
        b"message_delta" => Some(StreamMarker::MessageDelta),
        b"message_stop" => Some(StreamMarker::MessageStop),
        _ => None,
    }
}

fn first_u64(object: &serde_json::Map<String, serde_json::Value>, names: &[&str]) -> Option<u64> {
    names
        .iter()
        .find_map(|name| object.get(*name).and_then(serde_json::Value::as_u64))
}

/// Splits provider prompt usage with the same conservative rules as the
/// legacy quota scanner: Anthropic reports cache classes directly, while
/// OpenAI reports a total plus an optional cached subset.
fn prompt_usage_components(
    usage: &serde_json::Map<String, serde_json::Value>,
) -> (Option<u64>, Option<u64>) {
    let input = first_u64(usage, &["input_tokens", "prompt_tokens"]);
    let direct_cache = first_u64(usage, &["cache_read_input_tokens"]);
    let cache_creation = first_u64(
        usage,
        &["cache_creation_input_tokens", "cache_creation_tokens"],
    );
    if direct_cache.is_some() || cache_creation.is_some() {
        return (input, direct_cache);
    }
    let nested = if usage.contains_key("input_tokens") {
        usage
            .get("input_tokens_details")
            .and_then(|details| details.as_object())
            .and_then(|details| details.get("cached_tokens"))
            .and_then(serde_json::Value::as_u64)
    } else {
        usage
            .get("prompt_tokens_details")
            .and_then(|details| details.as_object())
            .and_then(|details| details.get("cached_tokens"))
            .and_then(serde_json::Value::as_u64)
    };
    match (input, nested) {
        (Some(total), Some(cached)) if cached <= total => (Some(total - cached), Some(cached)),
        _ => (input, None),
    }
}

/// Performs the allocation-free byte check that runs before JSON parsing.
fn prefilter(line: &[u8]) -> bool {
    let payload = line.strip_prefix(b"data: ").unwrap_or(line);
    if payload == b"[DONE]" {
        return true;
    }
    [
        b"usage".as_slice(),
        b"message_start".as_slice(),
        b"message_delta".as_slice(),
        b"message_stop".as_slice(),
        b"response.completed".as_slice(),
        b"response.incomplete".as_slice(),
        b"response.failed".as_slice(),
        b"\"error\"".as_slice(),
    ]
    .iter()
    .any(|marker| {
        payload
            .windows(marker.len())
            .any(|window| window == *marker)
    })
}

#[cfg(test)]
mod tests {
    use super::{StreamMarker, StreamScanner, TerminalEvent, UsageFacts};

    const CORPUS: &[&[u8]] = &[
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7,\"cache_read_input_tokens\":2}}}\n",
        b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":3}}\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n",
        b"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":4,\"cached_tokens\":5}}}\n",
    ];

    fn scan_at_offsets(fixture: &[u8], offsets: &[usize]) -> (Vec<u8>, super::StreamFacts) {
        let mut scanner = StreamScanner::new();
        let mut forwarded = Vec::new();
        let mut start = 0;
        for &end in offsets.iter().chain(std::iter::once(&fixture.len())) {
            let output = scanner.scan(&fixture[start..end]);
            forwarded.extend_from_slice(&output.bytes);
            start = end;
        }
        (forwarded, scanner.finish())
    }

    #[test]
    fn corpus_matches_at_every_small_fixture_offset() {
        for fixture in CORPUS.iter().take(2) {
            let (_, expected) = scan_at_offsets(fixture, &[]);
            for offset in 0..=fixture.len() {
                let (forwarded, actual) = scan_at_offsets(fixture, &[offset]);
                assert_eq!(forwarded, *fixture);
                assert_eq!(actual.usage, expected.usage);
                assert_eq!(actual.terminal, expected.terminal);
                assert_eq!(actual.end_event, expected.end_event);
            }
        }
    }

    #[test]
    fn large_fixture_matches_at_seeded_offsets_and_prefilters_unmarked_lines() {
        let mut fixture = Vec::new();
        fixture.extend_from_slice(b"data: {\"delta\":\"ordinary\"}\n");
        fixture.extend_from_slice(CORPUS[2]);
        fixture.extend_from_slice(b"data: {\"delta\":\"ordinary\"}\n");
        let (forwarded, facts) = scan_at_offsets(&fixture, &[3, 17, 41, 89]);
        assert_eq!(forwarded, fixture);
        assert_eq!(facts.terminal, Some(TerminalEvent::Complete));
        assert_eq!(facts.parsed_lines, facts.marked_lines);
        assert!(facts.marked_lines < 4);
    }

    #[test]
    fn usage_at_chunk_boundary_is_not_dropped() {
        let fixture = CORPUS[0];
        let boundary = fixture
            .windows(b"input_tokens".len())
            .position(|window| window == b"input_tokens")
            .expect("fixture contains usage marker")
            + 4;
        let (_, facts) = scan_at_offsets(fixture, &[boundary]);
        assert_eq!(
            facts.usage,
            UsageFacts::Known {
                input_tokens: 7,
                output_tokens: 0,
                cache_read_tokens: Some(2),
                cache_creation_tokens: None,
            }
        );
    }

    #[test]
    fn responses_done_without_completed_is_stream_end_not_completion() {
        let (_, facts) = scan_at_offsets(b"data: [DONE]\n", &[]);
        assert_eq!(facts.terminal, Some(TerminalEvent::StreamEnd));
        assert_eq!(facts.end_event, Some(StreamMarker::Done));
    }

    #[test]
    fn ordinary_lines_are_forwarded_without_json_parsing() {
        let mut scanner = StreamScanner::new();
        let output = scanner.scan(b"data: {\"delta\":\"hello\"}\n");
        assert_eq!(output.bytes, b"data: {\"delta\":\"hello\"}\n");
        assert_eq!(scanner.parsed_lines(), 0);
        assert_eq!(
            scanner.finish().terminal,
            Some(TerminalEvent::UnexpectedEnd)
        );
        assert_eq!(scanner.facts().first_event, None);
        assert_eq!(scanner.facts().end_event, None);
        assert!(scanner.facts().committed);
        assert_eq!(scanner.facts().forwarded_bytes, output.bytes.len() as u64);
        assert_eq!(scanner.facts().usage, UsageFacts::Unknown);
        assert!(!scanner.facts().cache_classes.read);
        assert!(!scanner.facts().cache_classes.creation);
        assert_eq!(scanner.facts().marked_lines, 0);
    }

    #[test]
    fn first_marker_is_stable() {
        let (_, facts) = scan_at_offsets(CORPUS[0], &[]);
        assert_eq!(facts.first_event, Some(StreamMarker::MessageStart));
        assert_eq!(facts.end_event, None);
    }

    /// Two `message_delta` frames carry cumulative totals; a smaller later
    /// total is malformed and never lowers the count (CQ-01 replaced the
    /// additive pin this test used to carry: 3 then 2 is 3, never 5).
    #[test]
    fn anthropic_delta_usage_keeps_the_largest_cumulative_total() {
        let fixture = b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":3}}\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n";
        let (_, facts) = scan_at_offsets(fixture, &[]);
        assert_eq!(
            facts.usage,
            UsageFacts::Known {
                input_tokens: 0,
                output_tokens: 3,
                cache_read_tokens: None,
                cache_creation_tokens: None,
            }
        );
    }

    /// CQ-01 (VIBE-3143): `message_delta.usage.output_tokens` is cumulative;
    /// 3 then 5 is 5 output tokens, never 8 (nor 9 with message_start's 1).
    #[test]
    fn anthropic_delta_usage_is_the_latest_cumulative_total() {
        let fixture = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":3}}\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n";
        let (_, facts) = scan_at_offsets(fixture, &[]);
        assert_eq!(
            facts.usage,
            UsageFacts::Known {
                input_tokens: 10,
                output_tokens: 5,
                cache_read_tokens: None,
                cache_creation_tokens: None,
            },
            "OBSERVED {:?}; EXPECTED the last cumulative total, 5",
            facts.usage
        );
    }
}
