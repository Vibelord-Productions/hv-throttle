//! Anthropic Messages wire adapter for HV-TRR-42.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "HV-TRR-73 connects the adapter; until then only its tests call it"
    )
)]

use hv_inference::dispatch::tap::{
    StreamFacts, StreamScanner, TerminalEvent, UsageFacts,
};
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit, WireError};
use hv_inference::http::facts::{FactEdit, RequestFacts};

/// The Anthropic Messages adapter used by Claude, Kimi, Muse Code, and Z.ai.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AnthropicAdapter;

impl AnthropicAdapter {
    /// Creates the stateless Anthropic Messages adapter.
    pub(crate) const fn new() -> Self {
        Self
    }
}

impl WireAdapter for AnthropicAdapter {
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
        if body.is_empty() {
            return Err(WireError::InvalidResponse);
        }

        let lower = body
            .iter()
            .map(|byte| byte.to_ascii_lowercase())
            .collect::<Vec<_>>();
        let has = |marker: &[u8]| lower.windows(marker.len()).any(|window| window == marker);

        if response.status == 429 {
            if let Some(code) = zai_business_code(body) {
                return Ok(if is_zai_durable_code(code) {
                    Verdict::BalanceExhausted
                } else {
                    Verdict::RateLimited
                });
            }
            if has(b"exceeded_current_quota_error")
                || has(b"exceeded your current quota")
                || has(b"exceeded your current token quota")
                || has(b"check your account balance")
                || has(b"insufficient balance")
                || has(b"recharge your account")
                || has(b"insufficient quota")
                || has(b"insufficient credit")
            {
                return Ok(Verdict::BalanceExhausted);
            }
            return Ok(Verdict::RateLimited);
        }

        if has(b"model_not_found")
            || has(b"model unavailable")
            || has(b"not supported when using codex")
        {
            return Ok(Verdict::ModelUnavailable);
        }
        if has(b"authentication_error")
            || has(b"invalid credential")
            || has(b"invalid api key")
            || has(b"invalid key")
        {
            return Ok(Verdict::AuthenticationRejected);
        }
        if has(b"server_is_overloaded")
            || has(b"overloaded_error")
            || has(b"overloaded")
            || has(b"slow_down")
        {
            return Ok(Verdict::Overloaded);
        }
        if has(b"rate_limit_error") || has(b"rate_limit_reached") || has(b"rate limit") {
            return Ok(Verdict::RateLimited);
        }
        if has(b"invalid_request_error") || has(b"invalid request") || has(b"bad_request") {
            return Ok(Verdict::RequestRejected);
        }

        Ok(match response.status {
            200..=299 => Verdict::Accepted,
            401 => Verdict::AuthenticationRejected,
            402 => Verdict::BalanceExhausted,
            408 | 425 | 500..=504 => Verdict::RetryableFailure,
            529 => Verdict::Overloaded,
            400 | 422 => Verdict::RequestRejected,
            403 => Verdict::TerminalFailure,
            _ => Verdict::TerminalFailure,
        })
    }

    fn scan(&self, frame: &[u8], facts: &mut StreamFacts) -> Result<(), WireError> {
        if frame.is_empty() {
            return Err(WireError::InvalidResponse);
        }
        validate_sse_json(frame)?;

        let mut input = frame.to_vec();
        if !input.ends_with(b"\n") {
            input.push(b'\n');
        }
        let mut scanner = StreamScanner::new();
        let scanned = scanner.scan(&input).facts;
        merge_facts(facts, scanned, frame.len() as u64);
        Ok(())
    }

    fn edit(
        &self,
        facts: &RequestFacts,
        body: &[u8],
        edits: &[WireEdit],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        let mut current = body.to_vec();
        let mut current_facts = facts.clone();
        for edit in edits {
            let fact_edit = match edit {
                WireEdit::Model(model) => FactEdit::Model(model.clone()),
                WireEdit::MaxTokens(value) => FactEdit::MaxTokens(*value),
                WireEdit::MaxOutputTokens(value) => FactEdit::MaxOutputTokens(*value),
                WireEdit::RemoveSpeed => FactEdit::RemoveSpeed,
            };
            let mut edited = Vec::new();
            current_facts
                .edit(&current, fact_edit, &mut edited)
                .map_err(map_fact_error)?;
            current = edited;
            current_facts = RequestFacts::from_body(&current, current_facts.classifier.class)
                .map_err(|_| WireError::InvalidRequest)?;
        }
        output.clear();
        output.extend_from_slice(&current);
        Ok(())
    }
}

fn map_fact_error(error: hv_inference::http::facts::FactsError) -> WireError {
    match error {
        hv_inference::http::facts::FactsError::InvalidSpan => WireError::InvalidSpan,
        hv_inference::http::facts::FactsError::UnregisteredEdit => WireError::UnsupportedEdit,
        _ => WireError::InvalidRequest,
    }
}

fn validate_sse_json(frame: &[u8]) -> Result<(), WireError> {
    for line in frame.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(payload) = line.strip_prefix(b"data: ") else {
            continue;
        };
        if payload == b"[DONE]" || payload.is_empty() {
            continue;
        }
        serde_json::from_slice::<serde_json::Value>(payload)
            .map_err(|_| WireError::InvalidResponse)?;
    }
    Ok(())
}

fn merge_facts(target: &mut StreamFacts, scanned: StreamFacts, forwarded: u64) {
    target.forwarded_bytes = target.forwarded_bytes.saturating_add(forwarded);
    target.committed |= scanned.committed;
    target.first_event = target.first_event.or(scanned.first_event);
    target.marked_lines = target.marked_lines.saturating_add(scanned.marked_lines);
    target.parsed_lines = target.parsed_lines.saturating_add(scanned.parsed_lines);
    target.cache_classes.read |= scanned.cache_classes.read;
    target.cache_classes.creation |= scanned.cache_classes.creation;
    target.terminal = merge_terminal(target.terminal, scanned.terminal);
    if target.terminal == scanned.terminal && scanned.end_event.is_some() {
        target.end_event = scanned.end_event;
    }
    target.usage = merge_usage(target.usage, scanned.usage);
}

fn merge_terminal(
    current: Option<TerminalEvent>,
    incoming: Option<TerminalEvent>,
) -> Option<TerminalEvent> {
    match (current, incoming) {
        (None, next) => next,
        (Some(previous), None) => Some(previous),
        (Some(TerminalEvent::UpstreamError), _) => Some(TerminalEvent::UpstreamError),
        (Some(TerminalEvent::Complete), Some(TerminalEvent::UpstreamError)) => {
            Some(TerminalEvent::UpstreamError)
        }
        (
            Some(TerminalEvent::StreamEnd),
            Some(TerminalEvent::Complete | TerminalEvent::UpstreamError),
        ) => incoming,
        (Some(previous), next) => next.or(Some(previous)),
    }
}

fn merge_usage(current: UsageFacts, incoming: UsageFacts) -> UsageFacts {
    match (current, incoming) {
        (
            UsageFacts::Known {
                input_tokens,
                output_tokens,
                cache_read_tokens,
                cache_creation_tokens,
            },
            UsageFacts::Known {
                input_tokens: next_input,
                output_tokens: next_output,
                cache_read_tokens: next_cache_read,
                cache_creation_tokens: next_cache_creation,
            },
        ) => UsageFacts::Known {
            input_tokens: input_tokens.max(next_input),
            output_tokens: output_tokens.max(next_output),
            cache_read_tokens: merge_optional_max(cache_read_tokens, next_cache_read),
            cache_creation_tokens: merge_optional_max(cache_creation_tokens, next_cache_creation),
        },
        (UsageFacts::Unknown, next) => next,
        (current, UsageFacts::Unknown) => current,
    }
}

fn merge_optional_max(current: Option<u64>, incoming: Option<u64>) -> Option<u64> {
    match (current, incoming) {
        (Some(current), Some(incoming)) => Some(current.max(incoming)),
        (Some(current), None) => Some(current),
        (None, incoming) => incoming,
    }
}

fn is_zai_durable_code(code: u32) -> bool {
    matches!(code, 1113 | 1308..=1311 | 1313..=1321)
}

fn zai_business_code(bytes: &[u8]) -> Option<u32> {
    fn numeric(value: &serde_json::Value) -> Option<u32> {
        match value {
            serde_json::Value::Number(number) => number.as_u64()?.try_into().ok(),
            serde_json::Value::String(text) => {
                let text = text.trim();
                (!text.is_empty()
                    && text.len() <= 9
                    && text.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| text.parse().ok())
                .flatten()
            }
            _ => None,
        }
    }
    fn bracketed(text: &str) -> Option<u32> {
        let rest = text.trim_start().strip_prefix('[')?;
        let (digits, _) = rest.split_once(']')?;
        (!digits.is_empty()
            && digits.len() <= 9
            && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
    }

    let value = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let mut current = Some(&value);
    for _ in 0..3 {
        let object = current?.as_object()?;
        for key in ["type", "code"] {
            if let Some(code) = object.get(key).and_then(numeric) {
                return Some(code);
            }
        }
        if let Some(code) = object
            .get("message")
            .and_then(serde_json::Value::as_str)
            .and_then(bracketed)
        {
            return Some(code);
        }
        current = object.get("error");
    }
    None
}
