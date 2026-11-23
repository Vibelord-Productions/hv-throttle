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
        if body.is_empty() {
            return Err(WireError::InvalidResponse);
        }

        let lower = body
            .iter()
            .map(|byte| byte.to_ascii_lowercase())
            .collect::<Vec<_>>();
        let has = |marker: &[u8]| lower.windows(marker.len()).any(|window| window == marker);

        if has(b"model_not_found")
            || has(b"model unavailable")
            || has(b"not supported when using codex")
        {
            return Ok(Verdict::ModelUnavailable);
        }
        if deepseek_balance_exhausted(body) {
            return Ok(Verdict::RateLimited);
        }
        if has(b"insufficient_balance")
            || has(b"insufficient_quota")
            || has(b"insufficient balance")
            || has(b"quota exhausted")
            || has(b"recharge your account")
            || has(b"\"1113\"")
            || has(b"\"1308\"")
            || has(b"[1310]")
        {
            return Ok(Verdict::BalanceExhausted);
        }
        if has(b"authentication_error")
            || has(b"invalid credential")
            || has(b"invalid api key")
            || has(b"invalid key")
        {
            return Ok(Verdict::AuthenticationRejected);
        }
        if has(b"server_is_overloaded") || has(b"overloaded_error") || has(b"slow_down") {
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
            429 => Verdict::RateLimited,
            529 => Verdict::Overloaded,
            400 | 403 | 422 => Verdict::RequestRejected,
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

fn deepseek_balance_exhausted(body: &[u8]) -> bool {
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
    use super::deepseek_balance_exhausted;

    #[test]
    fn nested_balance_wording_is_detected() {
        assert!(deepseek_balance_exhausted(
            br#"{"error":{"message":"Insufficient Balance"}}"#
        ));
    }
}
