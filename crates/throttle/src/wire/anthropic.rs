//! Anthropic Messages wire adapter for HV-TRR-42.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "HV-TRR-73 connects the adapter; until then only its tests call it")
)]

use hv_inference::dispatch::tap::StreamFacts;
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit, WireError};
use hv_inference::http::facts::RequestFacts;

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
        Err(WireError::InvalidRequest)
    }
}
