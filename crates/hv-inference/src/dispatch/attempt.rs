//! Attempt machine vocabulary; no transitions or effects are implemented yet.

use crate::admission::owner::core::{Lease, LeaseOutcome, Refusal, Tick};

use super::tap::StreamFacts;
use super::wire::{ResponseFacts, Verdict};

/// Attempt phases; commitment permits only settlement, and Done accepts no events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptState {
    /// Admission granted a complete lease.
    Admitted,
    /// The driver is sending the upstream request.
    Sending,
    /// The driver awaits upstream headers before content commitment.
    AwaitingHeaders,
    /// Content crossed the replay boundary.
    Committed,
    /// Exactly one settlement was emitted.
    Done,
}

/// Observed attempt events only; none carries request, response, or credential bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum AttemptEvent {
    /// Admission supplied the lease for this attempt.
    LeaseGranted(Lease),
    /// The send failed before any upstream request bytes were sent.
    SendFailedBeforeBytes,
    /// The request was sent and now awaits response headers.
    RequestSent,
    /// Sanitized headers and the wire adapter's classification.
    Headers {
        /// Status and retry-delay facts only.
        response: ResponseFacts,
        /// The closed upstream classification.
        verdict: Verdict,
    },
    /// A transport failure, with unknown outcome until settlement resolves it.
    TransportError,
    /// The original request deadline elapsed.
    Deadline,
    /// The client disconnected or cancelled.
    ClientGone,
    /// The stream ended with observed usage and terminal facts.
    StreamEnd(StreamFacts),
    /// The upstream failed after commitment; only settlement remains legal.
    UpstreamError(StreamFacts),
}

/// Driver instructions; replay and rotation require pre-commit budget, never a second dispatch in audit mode.
#[derive(Debug, PartialEq, Eq)]
pub enum AttemptAction {
    /// Send with this capacity lease after the separate money authority permits it.
    Send(Lease),
    /// Release the current lease and acquire again with its account excluded.
    Rotate(LeaseOutcome),
    /// Retry before content commitment, consuming the shared attempt budget.
    Replay,
    /// Wait until the caller-supplied monotonic time.
    Backoff(Tick),
    /// Cross the irreversible content boundary; only Settle can follow.
    Commit,
    /// Report a typed local refusal, never a synthetic success.
    Refuse(Refusal),
    /// Emit exactly once per terminal path; unknown usage retains reserved liability.
    Settle(StreamFacts),
}
