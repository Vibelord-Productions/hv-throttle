#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "HV-TRR-73 connects the adapter; until then only its tests call it"
    )
)]

//! The OpenAI Responses wire used by Codex accounts.

use hv_inference::dispatch::tap::StreamFacts;
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit, WireError};
use hv_inference::http::facts::RequestFacts;

/// Renders and observes one Responses frame without retaining its bytes.
pub(crate) struct CodexWireAdapter;

impl CodexWireAdapter {
    /// The carrier consumed by the execution authority at ingress.
    pub(crate) const EXECUTION_CARRIER_HEADER: &'static str = "";

    /// Upper bound supplied to the driver for a strictly bound turn.
    pub(crate) const STRICT_PARK_CAP_MS: u64 = 0;
}

impl WireAdapter for CodexWireAdapter {
    fn render(
        &self,
        _facts: &RequestFacts,
        _body: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        output.clear();
        Ok(())
    }

    fn classify(&self, _response: &ResponseFacts, _body: &[u8]) -> Result<Verdict, WireError> {
        Err(WireError::InvalidResponse)
    }

    fn scan(&self, _frame: &[u8], _facts: &mut StreamFacts) -> Result<(), WireError> {
        Err(WireError::InvalidResponse)
    }

    fn edit(
        &self,
        _facts: &RequestFacts,
        _body: &[u8],
        _edits: &[WireEdit],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        output.clear();
        Ok(())
    }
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
        assert_eq!(CodexWireAdapter.edit(&facts, body, &edits, &mut output), Ok(()));
        let expected = br#"{ "input":{"model":"inner"}, "model": "new-model", "max_output_tokens":16 }"#;
        assert_eq!(output.as_slice(), expected);
        assert_eq!(CodexWireAdapter.edit(&facts, body, &[WireEdit::MaxTokens(12)], &mut output), Err(WireError::UnsupportedEdit));
        let stale = br#"{ "speed" : "fast", "input":{"model":"inner"}, "model": "bad", "max_output_tokens":90 }"#;
        assert_eq!(CodexWireAdapter.edit(&facts, stale, &edits[..1], &mut output), Err(WireError::InvalidSpan));
    }
}
