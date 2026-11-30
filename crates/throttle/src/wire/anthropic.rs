//! Anthropic Messages wire adapter for HV-TRR-42.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "HV-TRR-73 connects the adapter; until then only its tests call it"
    )
)]

use hv_inference::dispatch::tap::{StreamFacts, StreamScanner, TerminalEvent, UsageFacts};
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit, WireError};
use hv_inference::http::facts::{FactEdit, RequestFacts};

use crate::quota::ResponseFailureCode;

/// The provider-specific 429 arm used by an Anthropic Messages attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AnthropicDialect {
    /// Claude subscriptions and API keys inspect only the HTTP status.
    #[default]
    Claude,
    /// Kimi uses its typed balance and quota wording on HTTP 429.
    Kimi,
    /// Muse Code follows Claude's status-only 429 arm.
    MuseCode,
    /// Z.ai uses its numeric business code on HTTP 429.
    Zai,
    /// DeepSeek uses its narrow insufficient-balance wording on HTTP 429.
    DeepSeek,
}

/// The Anthropic Messages adapter used by Claude, Kimi, Muse Code, and Z.ai.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AnthropicAdapter {
    dialect: AnthropicDialect,
}

impl AnthropicAdapter {
    /// Creates the stateless Anthropic Messages adapter.
    pub(crate) const fn new() -> Self {
        Self::for_dialect(AnthropicDialect::Claude)
    }

    /// Creates an adapter with the provider-specific legacy 429 arm.
    pub(crate) const fn for_dialect(dialect: AnthropicDialect) -> Self {
        Self { dialect }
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
        if response.status == 429 {
            return Ok(classify_429(self.dialect, body));
        }

        if (200..=299).contains(&response.status) {
            return Ok(stream_failure_code(body)
                .map(verdict_for_failure_code)
                .unwrap_or(Verdict::Accepted));
        }

        Ok(match response.status {
            401 => Verdict::AuthenticationRejected,
            403 => Verdict::AuthenticationRejected,
            400 => classify_400(body),
            500 | 502 | 503 | 504 => Verdict::RetryableFailure,
            529 => Verdict::Overloaded,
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

fn classify_400(body: &[u8]) -> Verdict {
    let text = String::from_utf8_lossy(body);
    if text.contains("long context beta")
        || text.contains("not yet available for this subscription")
    {
        Verdict::LongContextRejected
    } else if text.contains("speed") {
        Verdict::SpeedRejected
    } else {
        Verdict::RequestRejected
    }
}

fn classify_429(dialect: AnthropicDialect, body: &[u8]) -> Verdict {
    match dialect {
        AnthropicDialect::Kimi => {
            if is_kimi_quota_exhausted_body(body) {
                Verdict::BalanceExhausted
            } else {
                Verdict::RateLimited
            }
        }
        AnthropicDialect::Zai => zai_business_code(body)
            .filter(|code| is_zai_durable_code(*code))
            .map(|_| Verdict::BalanceExhausted)
            .unwrap_or(Verdict::RateLimited),
        AnthropicDialect::DeepSeek => {
            if is_deepseek_quota_exhausted_body(body) {
                Verdict::BalanceExhausted
            } else {
                Verdict::RateLimited
            }
        }
        AnthropicDialect::Claude | AnthropicDialect::MuseCode => Verdict::RateLimited,
    }
}

fn map_fact_error(error: hv_inference::http::facts::FactsError) -> WireError {
    match error {
        hv_inference::http::facts::FactsError::InvalidSpan => WireError::InvalidSpan,
        hv_inference::http::facts::FactsError::UnregisteredEdit => WireError::UnsupportedEdit,
        _ => WireError::InvalidRequest,
    }
}

fn verdict_for_failure_code(code: ResponseFailureCode) -> Verdict {
    match code {
        ResponseFailureCode::ServerIsOverloaded | ResponseFailureCode::SlowDown => {
            Verdict::Overloaded
        }
        ResponseFailureCode::RateLimitExceeded => Verdict::RateLimited,
        ResponseFailureCode::ServerError => Verdict::RetryableFailure,
        ResponseFailureCode::PolicyCapacityUnavailable => Verdict::Overloaded,
        ResponseFailureCode::ModelNotFound => Verdict::ModelUnavailable,
        ResponseFailureCode::CreditBalanceExhausted => Verdict::BalanceExhausted,
        ResponseFailureCode::FlexUnavailable => Verdict::RequestRejected,
        ResponseFailureCode::Other => Verdict::TerminalFailure,
    }
}

#[derive(Clone, Copy)]
struct FailureEvent {
    code: ResponseFailureCode,
    code_absent: bool,
}

fn stream_failure_code(body: &[u8]) -> Option<ResponseFailureCode> {
    let mut selected = None;
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(payload) = line.strip_prefix(b"data: ") else {
            continue;
        };
        if payload == b"[DONE]" || payload.is_empty() {
            continue;
        }
        if let Some(event) = serde_json::from_slice::<serde_json::Value>(payload)
            .ok()
            .and_then(|value| failure_code_from_event(&value))
        {
            record_failure_event(&mut selected, event);
        }
    }
    if selected.is_none() {
        if let Some(event) = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|value| failure_code_from_event(&value))
        {
            record_failure_event(&mut selected, event);
        }
    }
    selected.map(|event| event.code)
}

fn failure_code_from_event(value: &serde_json::Value) -> Option<FailureEvent> {
    match value.get("type").and_then(serde_json::Value::as_str) {
        Some("response.failed") => Some(FailureEvent {
            code: response_failure_code(value.pointer("/response/error/code")),
            code_absent: false,
        }),
        Some("error") => Some(FailureEvent {
            code: crate::quota::error_event_failure_code(value),
            code_absent: matches!(
                crate::quota::error_event_code(value),
                crate::quota::ErrorEventCode::Absent
            ),
        }),
        _ => None,
    }
}

fn record_failure_event(selected: &mut Option<FailureEvent>, candidate: FailureEvent) {
    let Some(previous) = selected.as_mut() else {
        *selected = Some(candidate);
        return;
    };

    // Mirrors quota.rs:1897-1913. An absent-code error defers to a later
    // typed failure, while a present unknown code remains terminal Other.
    let refines_absent = previous.code_absent && candidate.code != ResponseFailureCode::Other;
    if refines_absent {
        *previous = candidate;
    } else if candidate.code == ResponseFailureCode::Other && !candidate.code_absent {
        previous.code_absent = false;
    }
}

fn response_failure_code(value: Option<&serde_json::Value>) -> ResponseFailureCode {
    value
        .and_then(serde_json::Value::as_str)
        .and_then(ResponseFailureCode::from_code)
        .unwrap_or(ResponseFailureCode::Other)
}

fn is_kimi_quota_exhausted_body(bytes: &[u8]) -> bool {
    const CODE: &str = "exceeded_current_quota_error";
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };

    let mut current = Some(&value);
    let mut messages = Vec::new();
    for _ in 0..3 {
        let Some(object) = current.and_then(serde_json::Value::as_object) else {
            break;
        };
        if ["code", "type"].iter().any(|key| {
            object
                .get(*key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|candidate| candidate == CODE)
        }) {
            return true;
        }
        if let Some(message) = object.get("message").and_then(serde_json::Value::as_str) {
            messages.push(message.to_ascii_lowercase());
        }
        current = object.get("error");
    }
    messages.iter().any(|message| {
        message.contains("exceeded your current quota")
            || message.contains("exceeded your current token quota")
            || message.contains("check your account balance")
            || message.contains("insufficient balance")
            || message.contains("recharge your account")
            || message.contains("please recharge")
            || (message.contains("account") && message.contains("in arrears"))
    })
}

fn is_deepseek_quota_exhausted_body(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let mut current = Some(&value);
    for _ in 0..3 {
        let Some(object) = current.and_then(serde_json::Value::as_object) else {
            break;
        };
        if let Some(message) = object.get("message").and_then(serde_json::Value::as_str) {
            let normalized = message
                .to_ascii_lowercase()
                .chars()
                .map(|character| {
                    if character == '_' || character == '-' {
                        ' '
                    } else {
                        character
                    }
                })
                .collect::<String>();
            let normalized = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
            if [
                "insufficient balance",
                "insufficient quota",
                "insufficient credit",
            ]
            .iter()
            .any(|wording| normalized.contains(wording))
            {
                return true;
            }
        }
        current = object.get("error");
    }
    false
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
