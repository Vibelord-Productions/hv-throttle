#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "HV-TRR-73 connects the adapter; until then only its tests call it"
    )
)]

//! The OpenAI Responses wire used by Codex accounts.

use std::borrow::Cow;
use std::cmp::Reverse;

use hv_inference::dispatch::tap::{StreamFacts, StreamMarker, TerminalEvent, UsageFacts};
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit, WireError};
use hv_inference::http::facts::{ByteSpan, FactEdit, RequestFacts};
use serde::Deserialize;
use serde_json::Value;

use crate::quota::{self, ErrorEventCode, ResponseFailureCode, SseSemanticTerminal, UsageEvidence};

/// Renders and observes one Responses frame without retaining its bytes.
pub(crate) struct CodexWireAdapter;

impl CodexWireAdapter {
    /// The carrier consumed by the execution authority at ingress.
    pub(crate) const EXECUTION_CARRIER_HEADER: &'static str =
        crate::execution_grant::ATTEMPT_CARRIER_HEADER;

    /// Upper bound supplied to the driver for a strictly bound turn.
    pub(crate) const STRICT_PARK_CAP_MS: u64 = 45_000;
}

impl WireAdapter for CodexWireAdapter {
    fn render(
        &self,
        _facts: &RequestFacts,
        body: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        output.clear();
        output.extend_from_slice(body);
        Ok(())
    }

    fn classify(&self, response: &ResponseFacts, body: &[u8]) -> Result<Verdict, WireError> {
        Ok(match response.status {
            200..=299 if body.is_empty() => Verdict::Accepted,
            200..=299 => {
                let mut failure = None;
                visit_events(body, |event| {
                    // A codeless error can be refined. A present unknown code
                    // and the first typed failure are final.
                    if let (None | Some(ErrorEventCode::Absent), Ok(Event::Failed(_, code))) =
                        (failure, event)
                    {
                        failure = Some(code);
                    }
                    Ok(())
                })?;
                match failure {
                    None => Verdict::Accepted,
                    Some(ErrorEventCode::Typed(code)) => failure_verdict(code),
                    Some(ErrorEventCode::Absent | ErrorEventCode::Unknown) => {
                        Verdict::TerminalFailure
                    }
                }
            }
            401 => Verdict::AuthenticationRejected,
            429 => Verdict::RateLimited,
            529 => Verdict::Overloaded,
            500.. => Verdict::RetryableFailure,
            status @ (400 | 403) => {
                let text = String::from_utf8_lossy(body);
                if crate::codex_entitlement::is_entitlement_refusal(status, &text) {
                    Verdict::ModelUnavailable
                } else if status == 403 {
                    Verdict::AuthenticationRejected
                } else {
                    Verdict::RequestRejected
                }
            }
            _ => Verdict::TerminalFailure,
        })
    }

    fn scan(&self, frame: &[u8], facts: &mut StreamFacts) -> Result<(), WireError> {
        let mut next = facts.clone();
        visit_events(frame, |event| {
            let event = event?;
            next.marked_lines = next.marked_lines.saturating_add(1);
            if !matches!(event, Event::Done) {
                next.parsed_lines = next.parsed_lines.saturating_add(1);
            }
            match event {
                Event::Other => {}
                Event::Done => observe_marker(&mut next, StreamMarker::Done, UsageFacts::Unknown),
                Event::Failed(marker, _) => observe_marker(&mut next, marker, UsageFacts::Unknown),
                Event::Incomplete => observe_marker(
                    &mut next,
                    StreamMarker::ResponseIncomplete,
                    UsageFacts::Unknown,
                ),
                Event::Complete(bytes) | Event::Buffered(bytes) => {
                    let evidence = quota::extract_responses_usage_evidence_from_json(bytes);
                    let marker = match evidence.semantic_terminal {
                        SseSemanticTerminal::Completed => StreamMarker::ResponseCompleted,
                        SseSemanticTerminal::Incomplete => StreamMarker::ResponseIncomplete,
                        SseSemanticTerminal::Failed(_) => StreamMarker::ResponseFailed,
                        SseSemanticTerminal::Absent => return Ok(()),
                    };
                    observe_marker(&mut next, marker, definitive_usage(&evidence));
                }
            }
            Ok(())
        })?;
        next.forwarded_bytes = next.forwarded_bytes.saturating_add(frame.len() as u64);
        next.committed |= !frame.is_empty();
        *facts = next;
        Ok(())
    }

    fn edit(
        &self,
        facts: &RequestFacts,
        body: &[u8],
        edits: &[WireEdit],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        if edits.is_empty() {
            return self.render(facts, body, output);
        }
        let mut changes = Vec::new();
        let mut insert_cap = None;
        for edit in edits {
            let (span, expected, change) = match edit {
                WireEdit::Model(model) => (
                    facts.spans.model,
                    Value::from(facts.model.as_str()),
                    FactEdit::Model(model.clone()),
                ),
                WireEdit::MaxOutputTokens(limit) => {
                    let limit = facts
                        .max_output_tokens
                        .map_or(*limit, |value| value.min(*limit));
                    if facts.spans.max_output_tokens.is_none() && facts.max_output_tokens.is_none()
                    {
                        if insert_cap.replace(limit).is_some() {
                            return Err(WireError::InvalidSpan);
                        }
                        continue;
                    }
                    (
                        facts.spans.max_output_tokens,
                        Value::from(facts.max_output_tokens),
                        FactEdit::MaxOutputTokens(limit),
                    )
                }
                WireEdit::RemoveSpeed => (
                    facts.spans.speed,
                    Value::from(facts.speed.as_ref().map(|name| name.as_str())),
                    FactEdit::RemoveSpeed,
                ),
                WireEdit::MaxTokens(_) => return Err(WireError::UnsupportedEdit),
            };
            let span = span.ok_or(WireError::InvalidSpan)?;
            let original = body
                .get(span.start..span.end)
                .ok_or(WireError::InvalidSpan)?;
            if serde_json::from_slice::<Value>(original).ok().as_ref() != Some(&expected) {
                return Err(WireError::InvalidSpan);
            }
            changes.push((span, change));
        }

        // Right-to-left application keeps all outstanding offsets valid.
        changes.sort_unstable_by_key(|(span, _)| Reverse(span.start));
        let mut current = body.to_vec();
        let mut scratch = Vec::new();
        let mut right = body.len();
        for (ByteSpan { start, end }, edit) in changes {
            if end > right {
                return Err(WireError::InvalidSpan);
            }
            facts
                .edit(&current, edit, &mut scratch)
                .map_err(|_| WireError::InvalidSpan)?;
            std::mem::swap(&mut current, &mut scratch);
            right = start;
        }
        if let Some(cap) = insert_cap {
            insert_output_cap(&mut current, cap)?;
        }
        *output = current;
        Ok(())
    }
}

fn failure_verdict(code: ResponseFailureCode) -> Verdict {
    match code {
        ResponseFailureCode::ServerIsOverloaded
        | ResponseFailureCode::SlowDown
        | ResponseFailureCode::PolicyCapacityUnavailable => Verdict::Overloaded,
        ResponseFailureCode::RateLimitExceeded => Verdict::RateLimited,
        ResponseFailureCode::ServerError => Verdict::RetryableFailure,
        ResponseFailureCode::ModelNotFound => Verdict::ModelUnavailable,
        ResponseFailureCode::CreditBalanceExhausted => Verdict::BalanceExhausted,
        ResponseFailureCode::FlexUnavailable => Verdict::RequestRejected,
        ResponseFailureCode::Other => Verdict::TerminalFailure,
    }
}

enum Event<'a> {
    Other,
    Done,
    Complete(&'a [u8]),
    Incomplete,
    Failed(StreamMarker, ErrorEventCode),
    Buffered(&'a [u8]),
}

// The common output-delta path borrows its discriminator and skips the text.
#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    object: Option<Cow<'a, str>>,
}

fn event(bytes: &[u8], buffered: bool) -> Result<Event<'_>, WireError> {
    let envelope: Envelope<'_> =
        serde_json::from_slice(bytes).map_err(|_| WireError::InvalidResponse)?;
    Ok(match envelope.kind.as_deref() {
        Some("response.completed") => Event::Complete(bytes),
        Some("response.incomplete") => Event::Incomplete,
        Some("response.failed") => {
            let value: Value =
                serde_json::from_slice(bytes).map_err(|_| WireError::InvalidResponse)?;
            let code = value
                .pointer("/response/error/code")
                .and_then(Value::as_str)
                .and_then(ResponseFailureCode::from_code)
                .map_or(ErrorEventCode::Unknown, ErrorEventCode::Typed);
            Event::Failed(StreamMarker::ResponseFailed, code)
        }
        Some("error") => {
            let value: Value =
                serde_json::from_slice(bytes).map_err(|_| WireError::InvalidResponse)?;
            Event::Failed(StreamMarker::Error, quota::error_event_code(&value))
        }
        _ if buffered && envelope.object.as_deref() == Some("response") => Event::Buffered(bytes),
        _ => Event::Other,
    })
}

fn visit_events(
    frame: &[u8],
    mut visit: impl FnMut(Result<Event<'_>, WireError>) -> Result<(), WireError>,
) -> Result<(), WireError> {
    let trimmed = frame.trim_ascii_start();
    if trimmed.starts_with(b"{") {
        let parsed = event(trimmed, true)?;
        return visit(Ok(parsed));
    }
    let mut stream = !frame.is_empty() && trimmed.is_empty();
    for line in frame.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(payload) = line.strip_prefix(b"data: ") {
            stream = true;
            if payload == b"[DONE]" {
                visit(Ok(Event::Done))?;
            } else if !payload.trim_ascii_start().starts_with(b"{") || marked_payload(payload) {
                // A bad data line supplies no failure code. The verdict still
                // sees later events; a scan of the malformed frame reports it.
                visit(event(payload, false))?;
            }
        } else if line.starts_with(b"event:")
            || line.starts_with(b":")
            || line.starts_with(b"data:")
            || line.starts_with(b"id:")
            || line.starts_with(b"retry:")
        {
            stream = true;
        }
    }
    if stream {
        Ok(())
    } else {
        Err(WireError::InvalidResponse)
    }
}

// This prefilter only schedules decoding. An escaped JSON name takes the
// decoder path too. Generated text can never establish an event type.
fn marked_payload(bytes: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"response.completed",
        b"response.incomplete",
        b"response.failed",
        br#""error""#,
        br#""usage""#,
        // The two bytes `\u`, written as a plain byte string: the repository's
        // Rust-text scanner (build/served-actions.mjs) reads a `br"..."` as cooked.
        b"\\u",
    ];
    MARKERS
        .iter()
        .any(|marker| bytes.windows(marker.len()).any(|window| window == *marker))
}

fn definitive_usage(evidence: &UsageEvidence) -> UsageFacts {
    let Some(usage) = evidence.definitive() else {
        return UsageFacts::Unknown;
    };
    UsageFacts::Known {
        input_tokens: usage.input,
        output_tokens: usage.output,
        cache_read_tokens: usage
            .cache_read_evidence
            .is_observed()
            .then_some(usage.cache_read),
        cache_creation_tokens: usage
            .cache_creation_observed
            .then_some(usage.cache_creation),
    }
}

fn observe_marker(facts: &mut StreamFacts, marker: StreamMarker, usage: UsageFacts) {
    facts.first_event.get_or_insert(marker);
    if matches!(
        facts.terminal,
        Some(TerminalEvent::ClientGone | TerminalEvent::BodyLimit | TerminalEvent::Deadline)
    ) {
        return;
    }
    let terminal = match marker {
        StreamMarker::Done if facts.end_event.is_none() => TerminalEvent::StreamEnd,
        StreamMarker::ResponseCompleted if facts.terminal != Some(TerminalEvent::UpstreamError) => {
            TerminalEvent::Complete
        }
        StreamMarker::ResponseIncomplete
            if !matches!(
                facts.end_event,
                Some(StreamMarker::Error | StreamMarker::ResponseFailed)
            ) =>
        {
            TerminalEvent::UpstreamError
        }
        StreamMarker::Error | StreamMarker::ResponseFailed => TerminalEvent::UpstreamError,
        _ => return,
    };
    facts.end_event = Some(marker);
    facts.terminal = Some(terminal);
    facts.usage = usage;
    facts.cache_classes.read = matches!(
        usage,
        UsageFacts::Known {
            cache_read_tokens: Some(_),
            ..
        }
    );
    facts.cache_classes.creation = matches!(
        usage,
        UsageFacts::Known {
            cache_creation_tokens: Some(_),
            ..
        }
    );
}

// The legacy JSON writer inserts a missing cap in its map's iteration order.
// Keep offsets in a map with that same order. Skip each original value without
// copying it, so even whitespace, duplicated unrelated keys and escapes survive.
fn insert_output_cap(body: &mut Vec<u8>, cap: u64) -> Result<(), WireError> {
    const FIELD: &str = "max_output_tokens";
    let mut rest = body
        .trim_ascii_start()
        .strip_prefix(b"{")
        .ok_or(WireError::InvalidRequest)?;
    let mut offsets = serde_json::Map::new();
    let end = loop {
        rest = rest.trim_ascii_start();
        let start = body.len() - rest.len();
        let key: String = read_json_prefix(&mut rest)?;
        if key == FIELD {
            return Err(WireError::InvalidSpan);
        }
        offsets.insert(key, Value::from(start));
        rest = rest
            .trim_ascii_start()
            .strip_prefix(b":")
            .ok_or(WireError::InvalidRequest)?;
        let _: serde::de::IgnoredAny = read_json_prefix(&mut rest)?;
        rest = rest.trim_ascii_start();
        if let Some(after) = rest.strip_prefix(b"}") {
            if !after.trim_ascii().is_empty() {
                return Err(WireError::InvalidRequest);
            }
            break body.len() - rest.len();
        }
        rest = rest.strip_prefix(b",").ok_or(WireError::InvalidRequest)?;
    };
    offsets.insert(FIELD.to_owned(), Value::Null);
    let following = offsets
        .iter()
        .skip_while(|(key, _)| key.as_str() != FIELD)
        .nth(1);
    let (position, member) = match following {
        Some((_, offset)) => {
            let position = offset
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(WireError::InvalidSpan)?;
            (position, format!(r#""{FIELD}":{cap},"#))
        }
        None => (end, format!(r#","{FIELD}":{cap}"#)),
    };
    drop(body.splice(position..position, member.bytes()));
    Ok(())
}

fn read_json_prefix<'a, T: Deserialize<'a>>(input: &mut &'a [u8]) -> Result<T, WireError> {
    let bytes = *input;
    let mut values = serde_json::Deserializer::from_slice(bytes).into_iter::<T>();
    let value = values
        .next()
        .and_then(Result::ok)
        .ok_or(WireError::InvalidRequest)?;
    *input = &bytes[values.byte_offset()..];
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::Name;
    use hv_contracts::model::RequestClass;

    #[test]
    fn registered_edits_preserve_adjacent_bytes_and_refuse_stale_spans() {
        let body = br#"{ "speed" : "fast", "input":{"model":"inner"}, "model": "old", "max_output_tokens":90 }"#;
        let facts = RequestFacts::from_body(body, RequestClass::Main).unwrap();
        let edits = [
            WireEdit::Model(Name::new("new-model").unwrap()),
            WireEdit::MaxOutputTokens(16),
            WireEdit::RemoveSpeed,
        ];
        let mut output = Vec::new();
        assert_eq!(
            CodexWireAdapter.edit(&facts, body, &edits, &mut output),
            Ok(())
        );
        let expected =
            br#"{ "input":{"model":"inner"}, "model": "new-model", "max_output_tokens":16 }"#;
        assert_eq!(output.as_slice(), expected);
        assert_eq!(
            CodexWireAdapter.edit(&facts, body, &[WireEdit::MaxTokens(12)], &mut output),
            Err(WireError::UnsupportedEdit)
        );
        let stale = br#"{ "speed" : "fast", "input":{"model":"inner"}, "model": "bad", "max_output_tokens":90 }"#;
        assert_eq!(
            CodexWireAdapter.edit(&facts, stale, &edits[..1], &mut output),
            Err(WireError::InvalidSpan)
        );
    }
}
