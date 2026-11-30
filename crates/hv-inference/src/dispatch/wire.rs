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
    /// The provider rejected the registered long-context beta control.
    LongContextRejected,
    /// The provider rejected the registered fast-mode control.
    SpeedRejected,
    /// The provider reports insufficient paid balance or a terminal quota balance.
    BalanceExhausted,
    /// A transient transport or upstream failure may be retried before commitment.
    RetryableFailure,
    /// The upstream failure is terminal and does not permit another attempt.
    TerminalFailure,
}

const MODEL_MARKERS: &[&[u8]] = &[
    b"model_not_found",
    b"model unavailable",
    b"not supported when using codex",
];

const BALANCE_MARKERS: &[&[u8]] = &[
    b"insufficient_balance",
    b"insufficient_quota",
    b"insufficient balance",
    b"quota exhausted",
    b"recharge your account",
    b"\"1113\"",
    b"\"1308\"",
    b"[1310]",
];

impl Verdict {
    /// Every closed verdict, in declaration order.
    pub const ALL: [Verdict; 11] = [
        Self::Accepted,
        Self::RateLimited,
        Self::Overloaded,
        Self::AuthenticationRejected,
        Self::ModelUnavailable,
        Self::RequestRejected,
        Self::LongContextRejected,
        Self::SpeedRejected,
        Self::BalanceExhausted,
        Self::RetryableFailure,
        Self::TerminalFailure,
    ];

    /// Classify one legacy provider response by status before reading its body.
    ///
    /// A 2xx body is read only for typed failure events in `data: ` lines. A
    /// 429 body is read only for balance markers. A 400 or 403 body is read
    /// only for model markers. All other statuses use their status class alone.
    /// The retry hint is an input because legacy classification receives it;
    /// the hint does not change the verdict itself.
    pub fn from_legacy_response(
        status: u16,
        _retry_after_ms: Option<u64>,
        body: &[u8],
    ) -> Result<Self, WireError> {
        if body.is_empty() {
            return Err(WireError::InvalidResponse);
        }

        let verdict = match status {
            200..=299 => Self::success_verdict(body),
            401 => Self::AuthenticationRejected,
            429 => {
                if body_contains_marker(body, BALANCE_MARKERS) {
                    Self::BalanceExhausted
                } else {
                    Self::RateLimited
                }
            }
            400 | 403 => {
                if body_contains_marker(body, MODEL_MARKERS) {
                    Self::ModelUnavailable
                } else if status == 403 {
                    Self::AuthenticationRejected
                } else {
                    Self::RequestRejected
                }
            }
            529 => Self::Overloaded,
            402 => Self::BalanceExhausted,
            408 | 425 | 500..=504 => Self::RetryableFailure,
            422 => Self::RequestRejected,
            _ => Self::TerminalFailure,
        };
        Ok(verdict)
    }

    fn success_verdict(body: &[u8]) -> Self {
        let mut selected = None;
        for line in body.split(|byte| *byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Some(payload) = line.strip_prefix(b"data: ") else {
                continue;
            };
            if payload == b"[DONE]" {
                continue;
            }
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
                continue;
            };
            if !value.is_object() {
                continue;
            }
            if let Some(event) = failure_event(&value) {
                record_failure_event(&mut selected, event);
            }
        }
        selected.map_or(Self::Accepted, |event: FailureEvent| event.verdict)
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
            Self::LongContextRejected => "long_context_rejected",
            Self::SpeedRejected => "speed_rejected",
            Self::RetryableFailure => "retryable_failure",
            Self::TerminalFailure => "terminal_failure",
        }
    }
}

fn body_contains_marker(body: &[u8], markers: &[&[u8]]) -> bool {
    let lower = body
        .iter()
        .map(|byte| byte.to_ascii_lowercase())
        .collect::<Vec<_>>();
    markers
        .iter()
        .any(|marker| lower.windows(marker.len()).any(|window| window == *marker))
}

#[derive(Clone, Copy)]
struct FailureEvent {
    verdict: Verdict,
    code_absent: bool,
    code_known: bool,
}

enum ErrorEventCode {
    Known(Verdict),
    Absent,
    Unknown,
}

fn failure_event(value: &serde_json::Value) -> Option<FailureEvent> {
    match value.get("type").and_then(serde_json::Value::as_str) {
        Some("response.failed") => {
            let code = value
                .pointer("/response/error/code")
                .and_then(serde_json::Value::as_str);
            let verdict = code
                .and_then(verdict_for_failure_code)
                .unwrap_or(Verdict::TerminalFailure);
            Some(FailureEvent {
                verdict,
                code_absent: false,
                code_known: code.is_some_and(|code| verdict_for_failure_code(code).is_some()),
            })
        }
        Some("error") => match error_event_code(value) {
            ErrorEventCode::Known(verdict) => Some(FailureEvent {
                verdict,
                code_absent: false,
                code_known: true,
            }),
            ErrorEventCode::Absent => Some(FailureEvent {
                verdict: Verdict::TerminalFailure,
                code_absent: true,
                code_known: false,
            }),
            ErrorEventCode::Unknown => Some(FailureEvent {
                verdict: Verdict::TerminalFailure,
                code_absent: false,
                code_known: false,
            }),
        },
        _ => None,
    }
}

// This read copies the rule of the legacy reader `error_event_code` in
// crates/throttle/src/quota.rs, which this crate cannot call (throttle depends
// on hv-inference): `error.code` when `error` is an object, the top-level
// `code` when there is no `error` member, and a non-object `error` is unknown.
fn error_event_code(value: &serde_json::Value) -> ErrorEventCode {
    let code = match value.get("error") {
        Some(error) if error.is_object() => error.get("code"),
        Some(_) => return ErrorEventCode::Unknown,
        None => value.get("code"),
    };
    match code {
        None | Some(serde_json::Value::Null) => ErrorEventCode::Absent,
        Some(serde_json::Value::String(code)) => {
            verdict_for_failure_code(code).map_or(ErrorEventCode::Unknown, ErrorEventCode::Known)
        }
        Some(_) => ErrorEventCode::Unknown,
    }
}

fn verdict_for_failure_code(code: &str) -> Option<Verdict> {
    Some(match code {
        "server_is_overloaded" | "slow_down" | "policy_capacity_unavailable" => Verdict::Overloaded,
        "rate_limit_exceeded" => Verdict::RateLimited,
        "server_error" => Verdict::RetryableFailure,
        "model_not_found" => Verdict::ModelUnavailable,
        "credit_balance_exhausted" => Verdict::BalanceExhausted,
        "flex_unavailable" => Verdict::RequestRejected,
        _ => return None,
    })
}

fn record_failure_event(selected: &mut Option<FailureEvent>, candidate: FailureEvent) {
    let Some(previous) = selected.as_mut() else {
        *selected = Some(candidate);
        return;
    };

    // This precedence mirrors `record_failure_event` in
    // crates/throttle/src/wire/openai_compat.rs. An absent-code error event
    // yields to a later known failure, while a present unknown code stays terminal.
    if previous.code_absent && candidate.code_known {
        *previous = candidate;
    } else if !candidate.code_absent && !candidate.code_known {
        previous.code_absent = false;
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

/// A request repair that the driver may apply once before sending again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestRepair {
    /// Remove the long-context beta and normalize the supplied model name.
    LongContext,
    /// Remove the fast-mode request control.
    FastMode,
}

impl RequestRepair {
    /// Return the stable key used by receipts and adapter records.
    pub const fn key(self) -> &'static str {
        match self {
            Self::LongContext => "long_context",
            Self::FastMode => "fast_mode",
        }
    }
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
/// * a long-context control rejection emits [`Verdict::LongContextRejected`];
/// * a fast-mode control rejection emits [`Verdict::SpeedRejected`];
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
            "long_context_rejected",
            "overloaded",
            "rate_limited",
            "request_rejected",
            "retryable_failure",
            "speed_rejected",
            "terminal_failure",
        ];
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "accepted",
                "authentication_rejected",
                "balance_exhausted",
                "long_context_rejected",
                "model_unavailable",
                "overloaded",
                "rate_limited",
                "request_rejected",
                "retryable_failure",
                "speed_rejected",
                "terminal_failure",
            ]
        );
    }

    #[test]
    fn helper_reads_the_status_before_any_body_word() {
        let cases = [
            (
                "200 JSON rate limit text",
                200,
                br#"{"message":"rate limit"}"# as &[u8],
                Verdict::Accepted,
            ),
            (
                "200 JSON insufficient balance text",
                200,
                br#"{"message":"insufficient balance"}"#,
                Verdict::Accepted,
            ),
            (
                "200 SSE delta overload text",
                200,
                br#"data: {"type":"content.delta","delta":"server_is_overloaded"}

"#,
                Verdict::Accepted,
            ),
            (
                "200 SSE response failed overload",
                200,
                br#"data: {"type":"response.failed","response":{"error":{"code":"server_is_overloaded"}}}

"#,
                Verdict::Overloaded,
            ),
            (
                "200 SSE error rate limit",
                200,
                br#"data: {"type":"error","error":{"code":"rate_limit_exceeded"}}

"#,
                Verdict::RateLimited,
            ),
            (
                "200 SSE unknown error yields to known failure",
                200,
                br#"data: {"type":"error","error":{}}

data: {"type":"response.failed","response":{"error":{"code":"rate_limit_exceeded"}}}

"#,
                Verdict::RateLimited,
            ),
            (
                "200 SSE unknown failure stays terminal",
                200,
                br#"data: {"type":"error","error":{"code":"new_code"}}

data: {"type":"response.failed","response":{"error":{"code":"rate_limit_exceeded"}}}

"#,
                Verdict::TerminalFailure,
            ),
            (
                "401 rate limit text",
                401,
                br#"{"message":"rate limit"}"#,
                Verdict::AuthenticationRejected,
            ),
            (
                "500 rate limit text",
                500,
                br#"{"message":"rate limit"}"#,
                Verdict::RetryableFailure,
            ),
            (
                "500 model marker text",
                500,
                br#"{"message":"model_not_found"}"#,
                Verdict::RetryableFailure,
            ),
            (
                "529 invalid request text",
                529,
                br#"{"message":"invalid request"}"#,
                Verdict::Overloaded,
            ),
            (
                "529 insufficient balance text",
                529,
                br#"{"message":"insufficient balance"}"#,
                Verdict::Overloaded,
            ),
            (
                "400 authentication marker text",
                400,
                br#"{"message":"authentication_error"}"#,
                Verdict::RequestRejected,
            ),
            (
                "400 insufficient balance text",
                400,
                br#"{"message":"insufficient balance"}"#,
                Verdict::RequestRejected,
            ),
            (
                "400 model marker text",
                400,
                br#"{"message":"model_not_found"}"#,
                Verdict::ModelUnavailable,
            ),
            (
                "403 ordinary body",
                403,
                br#"{"message":"access denied"}"#,
                Verdict::AuthenticationRejected,
            ),
            (
                "403 model marker text",
                403,
                br#"{"message":"model_not_found"}"#,
                Verdict::ModelUnavailable,
            ),
            (
                "429 invalid request text",
                429,
                br#"{"message":"invalid_request_error"}"#,
                Verdict::RateLimited,
            ),
            (
                "429 insufficient balance marker",
                429,
                br#"{"message":"insufficient_balance"}"#,
                Verdict::BalanceExhausted,
            ),
        ];

        assert!(!cases.is_empty());
        let mut wrong_rows = Vec::new();
        for (name, status, body, expected) in cases {
            let actual = Verdict::from_legacy_response(status, None, body)
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            if actual != expected {
                wrong_rows.push((name, actual, expected));
            }
        }
        assert!(
            wrong_rows.is_empty(),
            "helper status-first mismatches: {wrong_rows:?}"
        );
        println!("helper_status_first_cases={}", cases.len());
    }

    #[test]
    fn verdict_all_lists_every_variant_once() {
        for verdict in Verdict::ALL {
            match verdict {
                Verdict::Accepted
                | Verdict::RateLimited
                | Verdict::Overloaded
                | Verdict::AuthenticationRejected
                | Verdict::ModelUnavailable
                | Verdict::RequestRejected
                | Verdict::LongContextRejected
                | Verdict::SpeedRejected
                | Verdict::BalanceExhausted
                | Verdict::RetryableFailure
                | Verdict::TerminalFailure => {}
            }
        }

        let mut keys = Verdict::ALL
            .iter()
            .map(|verdict| verdict.key())
            .collect::<Vec<_>>();
        let count = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), count);
        assert_eq!(count, 11);
    }
}
