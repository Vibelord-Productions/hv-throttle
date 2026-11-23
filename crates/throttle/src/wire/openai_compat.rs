//! OpenAI-compatible chat wire adapter for HV-TRR-44.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "HV-TRR-73 connects the adapter; until then only its tests call it"
    )
)]

use hv_inference::dispatch::tap::{StreamFacts, StreamScanner, TerminalEvent, UsageFacts};
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit, WireError};
use hv_inference::http::facts::{FactEdit, FactsError, RequestFacts};

use crate::quota::ResponseFailureCode;

/// DeepSeek's OpenAI-compatible chat adapter.
pub(crate) struct OpenAiCompatAdapter;

impl WireAdapter for OpenAiCompatAdapter {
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
        if (200..=299).contains(&response.status) {
            return Ok(stream_failure_code(body)
                .map(verdict_for_failure_code)
                .unwrap_or(Verdict::Accepted));
        }

        if response.status == 429 {
            return Ok(if is_deepseek_quota_exhausted_body(body) {
                Verdict::BalanceExhausted
            } else {
                Verdict::RateLimited
            });
        }

        Ok(match response.status {
            401 => Verdict::AuthenticationRejected,
            529 => Verdict::Overloaded,
            400 => Verdict::RequestRejected,
            500 | 502 | 503 | 504 => Verdict::RetryableFailure,
            403 => Verdict::AuthenticationRejected,
            _ => Verdict::TerminalFailure,
        })
    }

    fn scan(&self, frame: &[u8], facts: &mut StreamFacts) -> Result<(), WireError> {
        let mut scanner = StreamScanner::new();
        scanner.scan(frame);
        let observed = scanner.finish();
        merge_stream_facts(facts, &observed);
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
        let mut next = Vec::new();
        for edit in edits {
            let fact_edit = match edit {
                WireEdit::Model(model) => FactEdit::Model(model.clone()),
                WireEdit::MaxTokens(value) => FactEdit::MaxTokens(*value),
                WireEdit::MaxOutputTokens(value) => FactEdit::MaxOutputTokens(*value),
                WireEdit::RemoveSpeed => FactEdit::RemoveSpeed,
            };
            current_facts
                .edit(&current, fact_edit, &mut next)
                .map_err(map_facts_error)?;
            std::mem::swap(&mut current, &mut next);
            current_facts = RequestFacts::parse(
                &current,
                current_facts.family.clone(),
                current_facts.classifier.class,
            )
            .map_err(map_facts_error)?;
        }
        output.clear();
        output.extend_from_slice(&current);
        Ok(())
    }
}

fn is_deepseek_quota_exhausted_body(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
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
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
            continue;
        };
        if let Some(event) = failure_code_from_event(&value) {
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

    // Mirrors crates/throttle/src/quota.rs:1896-1915. An absent-code error
    // defers to a later typed failure, while a present unknown code remains
    // terminal Other.
    let refines_absent =
        (previous.code_absent || previous.code == ResponseFailureCode::Other)
            && candidate.code != ResponseFailureCode::Other;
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

fn map_facts_error(error: FactsError) -> WireError {
    match error {
        FactsError::InvalidSpan => WireError::InvalidSpan,
        FactsError::UnregisteredEdit => WireError::UnsupportedEdit,
        FactsError::InvalidJson
        | FactsError::ExpectedObject
        | FactsError::MissingModel
        | FactsError::InvalidField(_)
        | FactsError::InvalidName => WireError::InvalidRequest,
    }
}

fn merge_stream_facts(target: &mut StreamFacts, observed: &StreamFacts) {
    target.forwarded_bytes = target
        .forwarded_bytes
        .saturating_add(observed.forwarded_bytes);
    target.committed |= observed.committed;
    if !matches!(observed.usage, UsageFacts::Unknown) {
        target.usage = observed.usage;
    }
    if target.first_event.is_none() {
        target.first_event = observed.first_event;
    }
    target.cache_classes.read |= observed.cache_classes.read;
    target.cache_classes.creation |= observed.cache_classes.creation;
    target.marked_lines = target.marked_lines.saturating_add(observed.marked_lines);
    target.parsed_lines = target.parsed_lines.saturating_add(observed.parsed_lines);

    let replace_terminal = match (target.terminal, observed.terminal) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(TerminalEvent::StreamEnd), Some(TerminalEvent::Complete))
        | (Some(TerminalEvent::StreamEnd), Some(TerminalEvent::UpstreamError))
        | (Some(TerminalEvent::Complete), Some(TerminalEvent::UpstreamError)) => true,
        _ => false,
    };
    if replace_terminal {
        target.terminal = observed.terminal;
        target.end_event = observed.end_event;
    } else if target.end_event.is_none() {
        target.end_event = observed.end_event;
    }
}

#[cfg(test)]
mod tests {
    use super::is_deepseek_quota_exhausted_body;

    #[test]
    fn nested_balance_wording_is_detected() {
        assert!(is_deepseek_quota_exhausted_body(
            br#"{"error":{"message":"Insufficient Balance"}}"#
        ));
    }
}
