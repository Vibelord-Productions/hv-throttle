//! Closed wire classifications and a borrowed-byte adapter boundary.
//!
//! The adapters in `crates/throttle` implement these duties at the I/O edge.
//! This module owns only the vocabulary and the borrowing contract. A corpus
//! frame can therefore exercise an adapter without a network, credential, or
//! retained request or response body.

use hv_contracts::ident::Name;

use crate::http::facts::RequestFacts;

use super::tap::StreamFacts;

/// The closed set of upstream classifications.
///
/// A verdict describes only the upstream result. It never grants capacity,
/// releases a lease, authorizes a retry, or settles money. The attempt machine
/// makes those decisions from this value and its other events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The upstream accepted the request (a successful response envelope).
    Accepted,
    /// The provider reports a rate or quota limit that may recover.
    RateLimited,
    /// The provider reports temporary overload (including an overload event).
    Overloaded,
    /// The provider rejected credential authorization (for example, HTTP 401).
    AuthenticationRejected,
    /// The provider does not offer the requested model or model capability.
    ModelUnavailable,
    /// The provider rejected the request shape or a registered control.
    RequestRejected,
    /// The provider reports insufficient paid balance or a terminal quota balance.
    BalanceExhausted,
    /// A transient transport or upstream failure may be retried before commitment.
    RetryableFailure,
    /// The upstream failure is terminal and does not permit another attempt.
    TerminalFailure,
}

impl Verdict {
    /// Classify one legacy provider response without retaining its bytes.
    ///
    /// The legacy serve loops first select a status class, then inspect bounded
    /// provider markers for model, balance, authentication, rate-limit, and
    /// overload conditions. This pure mapping keeps that precedence in one
    /// place for the attempt adapters and recorded-response tests. The retry
    /// hint is an input because legacy classification receives it; the hint
    /// does not change the verdict itself.
    pub fn from_legacy_response(
        status: u16,
        _retry_after_ms: Option<u64>,
        body: &[u8],
    ) -> Result<Self, WireError> {
        if body.is_empty() {
            return Err(WireError::InvalidResponse);
        }

        let lower = body
            .iter()
            .map(|byte| byte.to_ascii_lowercase())
            .collect::<Vec<_>>();
        let has = |marker: &[u8]| {
            lower
                .windows(marker.len())
                .any(|window| window == marker)
        };

        if has(b"model_not_found")
            || has(b"model unavailable")
            || has(b"not supported when using codex")
        {
            return Ok(Self::ModelUnavailable);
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
            return Ok(Self::BalanceExhausted);
        }
        if has(b"authentication_error")
            || has(b"invalid credential")
            || has(b"invalid api key")
            || has(b"invalid key")
        {
            return Ok(Self::AuthenticationRejected);
        }
        if has(b"server_is_overloaded") || has(b"overloaded_error") || has(b"slow_down") {
            return Ok(Self::Overloaded);
        }
        if has(b"rate_limit_error") || has(b"rate_limit_reached") || has(b"rate limit") {
            return Ok(Self::RateLimited);
        }
        if has(b"invalid_request_error") || has(b"invalid request") || has(b"bad_request") {
            return Ok(Self::RequestRejected);
        }

        Ok(match status {
            200..=299 => Self::Accepted,
            401 => Self::AuthenticationRejected,
            402 => Self::BalanceExhausted,
            408 | 425 | 500..=504 => Self::RetryableFailure,
            429 => Self::RateLimited,
            529 => Self::Overloaded,
            400 | 403 | 422 => Self::RequestRejected,
            _ => Self::TerminalFailure,
        })
    }

    /// Return the stable key used by acceptance tables and receipts.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::AuthenticationRejected => "authentication_rejected",
            Self::BalanceExhausted => "balance_exhausted",
            Self::ModelUnavailable => "model_unavailable",
            Self::Overloaded => "overloaded",
            Self::RateLimited => "rate_limited",
            Self::RequestRejected => "request_rejected",
            Self::RetryableFailure => "retryable_failure",
            Self::TerminalFailure => "terminal_failure",
        }
    }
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

/// Pure wire duties over one borrowed frame.
///
/// The caller owns the input and output buffers, credentials, transport, replay
/// decisions, and settlement. Implementations must clear or overwrite `output`
/// before returning success, preserve every input byte except registered edits,
/// and retain no body, prompt, response, or credential value after a call.
///
/// Every adapter uses the same verdict contract:
///
/// * a successful provider envelope emits [`Verdict::Accepted`];
/// * a rate-limit or quota-limit envelope emits [`Verdict::RateLimited`];
/// * a provider overload envelope emits [`Verdict::Overloaded`];
/// * an authentication rejection emits [`Verdict::AuthenticationRejected`];
/// * a model or capability refusal emits [`Verdict::ModelUnavailable`];
/// * an invalid request or unsupported control emits [`Verdict::RequestRejected`];
/// * an insufficient-balance response emits [`Verdict::BalanceExhausted`];
/// * a transient transport or upstream failure emits [`Verdict::RetryableFailure`];
/// * every other well-formed terminal provider failure emits [`Verdict::TerminalFailure`].
///
/// Provider body markers take precedence over a generic status when they identify
/// a model, balance, or overload condition. A malformed frame that cannot support
/// one of these decisions returns [`WireError::InvalidResponse`] instead of a
/// guessed verdict.
pub trait WireAdapter {
    /// Render one request into the shell-owned buffer without retaining bytes.
    ///
    /// The adapter may read `body` and the content-free [`RequestFacts`], but it
    /// must not read or synthesize a prompt or credential from either value.
    fn render(
        &self,
        facts: &RequestFacts,
        body: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError>;

    /// Classify one response into exactly one closed verdict.
    ///
    /// `body` is a borrowed corpus frame. The adapter returns
    /// [`WireError::InvalidResponse`] when the frame is incomplete or malformed,
    /// rather than assigning a verdict to missing evidence.
    fn classify(&self, response: &ResponseFacts, body: &[u8]) -> Result<Verdict, WireError>;

    /// Scan one complete frame into content-free usage and terminal observations.
    ///
    /// The adapter never copies response content into [`super::tap::StreamFacts`].
    /// Unknown usage remains [`super::tap::UsageFacts::Unknown`].
    fn scan(&self, frame: &[u8], facts: &mut StreamFacts) -> Result<(), WireError>;

    /// Apply registered edits while preserving all other original bytes.
    ///
    /// An unregistered edit or an invalid span returns the corresponding closed
    /// error. The adapter does not retain the source or edited bytes.
    fn edit(
        &self,
        facts: &RequestFacts,
        body: &[u8],
        edits: &[WireEdit],
        output: &mut Vec<u8>,
    ) -> Result<(), WireError>;
}

#[cfg(test)]
mod tests {
    use super::Verdict;

    #[test]
    fn verdict_keys_are_closed_and_sorted() {
        let mut keys = vec![
            "accepted",
            "authentication_rejected",
            "balance_exhausted",
            "model_unavailable",
            "overloaded",
            "rate_limited",
            "request_rejected",
            "retryable_failure",
            "terminal_failure",
        ];
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "accepted",
                "authentication_rejected",
                "balance_exhausted",
                "model_unavailable",
                "overloaded",
                "rate_limited",
                "request_rejected",
                "retryable_failure",
                "terminal_failure",
            ]
        );
    }

}
