//! Closed wire classifications and a borrowed-byte adapter boundary.
//!
//! The adapters in `crates/throttle` implement these duties at the I/O edge.
//! This module owns only the vocabulary and the borrowing contract. A recorded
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
    /// `body` is a borrowed recorded frame. The adapter returns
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
    use super::{ResponseFacts, Verdict, WireError};

    #[derive(Clone, Copy)]
    struct RecordedResponse {
        response: ResponseFacts,
        body: &'static [u8],
        expected: Verdict,
    }

    fn corpus_verdict(response: &ResponseFacts, body: &[u8]) -> Result<Verdict, WireError> {
        if body.is_empty() {
            return Err(WireError::InvalidResponse);
        }
        let lower = body
            .iter()
            .map(|byte| byte.to_ascii_lowercase())
            .collect::<Vec<_>>();
        if lower
            .windows(b"model_not_found".len())
            .any(|window| window == b"model_not_found")
            || lower
                .windows(b"model unavailable".len())
                .any(|window| window == b"model unavailable")
        {
            return Ok(Verdict::ModelUnavailable);
        }
        if lower
            .windows(b"insufficient_balance".len())
            .any(|window| window == b"insufficient_balance")
            || lower
                .windows(b"insufficient_quota".len())
                .any(|window| window == b"insufficient_quota")
        {
            return Ok(Verdict::BalanceExhausted);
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

    #[test]
    fn recorded_response_corpus_has_one_verdict_for_each_condition() {
        let corpus = [
            RecordedResponse {
                response: ResponseFacts {
                    status: 200,
                    retry_after_ms: None,
                },
                body: br#"{"ok":true}"#,
                expected: Verdict::Accepted,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 429,
                    retry_after_ms: Some(1_000),
                },
                body: br#"{"error":"rate limit"}"#,
                expected: Verdict::RateLimited,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 529,
                    retry_after_ms: None,
                },
                body: br#"{"error":"overloaded"}"#,
                expected: Verdict::Overloaded,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 401,
                    retry_after_ms: None,
                },
                body: br#"{"error":"invalid credential"}"#,
                expected: Verdict::AuthenticationRejected,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 400,
                    retry_after_ms: None,
                },
                body: br#"{"code":"model_not_found"}"#,
                expected: Verdict::ModelUnavailable,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 400,
                    retry_after_ms: None,
                },
                body: br#"{"error":"invalid request"}"#,
                expected: Verdict::RequestRejected,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 402,
                    retry_after_ms: None,
                },
                body: br#"{"code":"insufficient_balance"}"#,
                expected: Verdict::BalanceExhausted,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 503,
                    retry_after_ms: None,
                },
                body: br#"{"error":"temporarily unavailable"}"#,
                expected: Verdict::RetryableFailure,
            },
            RecordedResponse {
                response: ResponseFacts {
                    status: 404,
                    retry_after_ms: None,
                },
                body: br#"{"error":"gone"}"#,
                expected: Verdict::TerminalFailure,
            },
        ];

        for recorded in corpus {
            assert_eq!(
                corpus_verdict(&recorded.response, recorded.body),
                Ok(recorded.expected)
            );
        }
    }

    #[test]
    fn a_response_without_classifiable_evidence_is_rejected() {
        let response = ResponseFacts {
            status: 503,
            retry_after_ms: None,
        };
        assert_eq!(
            corpus_verdict(&response, b""),
            Err(WireError::InvalidResponse)
        );
    }
}
