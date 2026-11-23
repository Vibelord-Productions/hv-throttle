//! OpenAI-compatible chat wire adapter for HV-TRR-44.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "HV-TRR-73 connects the adapter; until then only its tests call it")
)]

use hv_inference::dispatch::tap::StreamFacts;
use hv_inference::dispatch::wire::{
    ResponseFacts, Verdict, WireAdapter, WireEdit, WireError,
};
use hv_inference::http::facts::RequestFacts;

/// DeepSeek's OpenAI-compatible chat adapter.
pub(crate) struct OpenAiCompatAdapter;

impl WireAdapter for OpenAiCompatAdapter {
    fn render(
        &self,
        _facts: &RequestFacts,
        _body: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        output.clear();
        Err(WireError::InvalidResponse)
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
        Err(WireError::InvalidResponse)
    }
}
