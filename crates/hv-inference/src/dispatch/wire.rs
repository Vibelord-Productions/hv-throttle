//! Closed wire classifications and a borrowed-byte adapter boundary.
//!
//! Adapters will implement these duties in the I/O shell. No implementation or
//! classification policy is installed by these declarations.

use hv_contracts::ident::Name;

use crate::http::facts::RequestFacts;

use super::tap::StreamFacts;

/// Upstream classifications only; a verdict neither grants capacity nor settles money.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The upstream accepted the request.
    Accepted,
    /// Provider capacity is temporarily exhausted.
    RateLimited,
    /// The provider is temporarily overloaded.
    Overloaded,
    /// The provider rejected credential authorization.
    AuthenticationRejected,
    /// The upstream does not offer the requested model.
    ModelUnavailable,
    /// The provider rejected the request shape or controls.
    RequestRejected,
    /// The provider reports insufficient paid balance.
    BalanceExhausted,
    /// A transient upstream failure may be retried before commitment.
    RetryableFailure,
    /// The upstream failure does not permit another attempt.
    TerminalFailure,
}

/// Sanitized response metadata only; raw headers and credential material stay in the shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseFacts {
    /// Observed HTTP status.
    pub status: u16,
    /// Provider retry delay, if known.
    pub retry_after_ms: Option<u64>,
}

/// Registered body edits only; no replacement prompt or arbitrary JSON patch is permitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireEdit {
    /// Replace the model name, including a registered suffix or fallback rewrite.
    Model(Name),
    /// Apply the paid Anthropic output cap.
    MaxTokens(u64),
    /// Apply the paid Responses output cap.
    MaxOutputTokens(u64),
    /// Remove the speed member for a registered retry.
    RemoveSpeed,
}

/// Adapter failures expose a closed reason, never provider content or credential values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The request cannot be represented by this wire.
    InvalidRequest,
    /// A recorded span does not identify the expected original value.
    InvalidSpan,
    /// The observed provider envelope cannot be classified or scanned.
    InvalidResponse,
    /// The requested edit is not registered for this wire.
    UnsupportedEdit,
}

/// Pure wire duties; bytes are borrowed for one call and never retained or logged.
///
/// Implementations preserve bytes except for registered edits. The caller owns
/// output buffers, credentials, transport, replay decisions, and settlement.
pub trait WireAdapter {
    /// Render into the shell-owned buffer without retaining body or credential bytes.
    fn render(
        &self,
        facts: &RequestFacts,
        body: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError>;

    /// Classify an answer into one verdict; inspect borrowed bytes without retaining them.
    fn classify(&self, response: &ResponseFacts, body: &[u8]) -> Result<Verdict, WireError>;

    /// Scan one complete frame into content-free usage and terminal observations.
    fn scan(&self, frame: &[u8], facts: &mut StreamFacts) -> Result<(), WireError>;

    /// Apply registered span edits while preserving all other original bytes.
    fn edit(
        &self,
        facts: &RequestFacts,
        body: &[u8],
        edits: &[WireEdit],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError>;
}
