//! The generic inbox the engine answers (PRD RKT-LN-3; harness model HC-4
//! item 2).
//!
//! Lanes delivers a message to a lane over its delivery chain. The chain is
//! the one delivery authority: it decides the rung and records
//! `delivered_by`. When the rung is the native inbox, the host hands the
//! delivery to the engine through [`InboxPort`], and the engine accepts or
//! refuses it. This port reads no bus and decides no route.
//!
//! The envelope document that carries the exchange (`bridge_message` with
//! `kind: inbox_deliver`, answered by `inbox_result`) is Lanes-owned
//! (`conversation::envelope`, not in this crate yet). This port therefore
//! carries the exchange as plain values; the adapter from the envelope to
//! these values is Lanes'.
//!
//! Direction: unlike the work, inference and policy ports, the engine
//! implements this one and the host side calls it. It lives here so the
//! host's delivery chain can name the same values without linking the
//! engine (decision A24: no host links `hv-engine`).
//!
//! This is a delivery protocol, not a surface. Rocket! renders no inbox,
//! lane picker or workspace directory (hypervibe PR #50).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::Generation;
use crate::ports::GrammarError;
use crate::ports::context::ContextStorePort;

/// The most characters one lane address segment may have.
const SEGMENT_MAX_CHARS: usize = 64;

/// A W15 lane address, `<board>.<slug>`: two segments joined by `.`, each a
/// lowercase ASCII letter or digit followed by at most 63 lowercase letters,
/// digits or `-`. An optional leading `@` is stripped on parse. A lane
/// address is never a session alias (harness model HC-5 item 8), and an
/// alias never parses as one.
///
/// ```
/// use hv_contracts::ports::messaging::LaneAddress;
///
/// let address = LaneAddress::parse("@hypervibe.rocket").unwrap();
/// assert_eq!(address.as_str(), "hypervibe.rocket");
/// assert!(LaneAddress::parse("brisk-amber-lantern").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LaneAddress(String);

impl LaneAddress {
    /// Parse an address, stripping one leading `@`.
    pub fn parse(text: &str) -> Result<LaneAddress, GrammarError> {
        let text = text.strip_prefix('@').unwrap_or(text);
        let mut segments = text.split('.');
        let valid = match (segments.next(), segments.next(), segments.next()) {
            (Some(board), Some(slug), None) => is_segment(board) && is_segment(slug),
            _ => false,
        };
        if valid {
            Ok(LaneAddress(text.to_owned()))
        } else {
            Err(GrammarError {
                grammar: "lane address",
            })
        }
    }

    /// The address, without a leading `@`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let first = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first
        && segment.chars().count() <= SEGMENT_MAX_CHARS
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl fmt::Display for LaneAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for LaneAddress {
    type Error = GrammarError;

    fn try_from(text: String) -> Result<Self, GrammarError> {
        LaneAddress::parse(&text)
    }
}

impl From<LaneAddress> for String {
    fn from(address: LaneAddress) -> String {
        address.0
    }
}

/// One delivery to the native inbox (harness model HC-4 item 2,
/// `inbox_deliver`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxDelivery {
    /// The W15 message id: the idempotency key, with the digest of the
    /// sender, the purpose and the text (lock item L18).
    pub message_id: String,
    /// The sending lane.
    pub from: LaneAddress,
    /// The FC-E7 purpose, opaque here.
    pub purpose: String,
    /// Plain text within W15's v1 bound (the external value
    /// `lanes.message_v1_max_bytes`); the caller has already bounded it.
    pub text: String,
    /// How long the delivery stays valid after it is received, in seconds.
    pub ttl_s: Option<u64>,
    /// The engine generation the sender addressed.
    pub expected_native_generation: Generation,
}

/// The engine's answer to one delivery (`inbox_result.outcome`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
pub enum InboxOutcome {
    /// The engine took the delivery.
    Accepted,
    /// The engine refused it.
    Refused {
        /// Why.
        reason: InboxRefusal,
    },
}

/// Why the engine refused a delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxRefusal {
    /// The delivery names another engine generation (harness model HC-4
    /// item 2).
    GenerationStale,
    /// Its time to live had passed when it arrived.
    Expired,
    /// The engine's inbox queue is full (setting `engine.inbox_queue_max`).
    QueueFull,
    /// The engine has no thread yet and holds nothing without one (setting
    /// `engine.inbox_hold_without_session`).
    NoSession,
    /// The context store could not commit the delivery's record, so the
    /// engine did not take it (PRD section 5B.20, "Journal cannot commit").
    /// The message stays with the sender's delivery chain.
    StoreUnavailable,
    /// The message id was accepted before with other content (lock item
    /// L18): a delivery dedupes by its message id and the digest of its
    /// sender, purpose and text, and the same id with another digest is
    /// refused, changing nothing. `operation_conflict` is the one word for
    /// an id reused with another payload (the #316 ruling).
    OperationConflict,
}

/// The FC-E7 purpose word of a delivery that asks for its own turn: while
/// a turn runs on the target thread, the engine queues it as a follow-up
/// turn instead of steering the running one (SPEC-TURN section 3.2,
/// PRD RKT-LN-3). Every other purpose word steers. The purpose words are
/// Lanes'; this is the one the engine reads.
pub const TASK_PURPOSE: &str = "task";

/// A delivery's life inside the engine: the contract value
/// `inbox.disposition` (PRD RKT-RT-2, RKT-RT-14), spelled exactly as listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxDisposition {
    /// Held until the next turn starts.
    Queued,
    /// Taken by the running turn, as a steer.
    Taken,
    /// In a model call.
    Absorbed,
    /// Delivered to its recipient without a model call.
    Delivered,
    /// Withdrawn; the cancel reason says why.
    Cancelled,
    /// Back in the queue after a take that did not reach a model call.
    Requeued,
}

impl InboxDisposition {
    /// Whether the delivery's life has ended (the contract value's
    /// `terminal` list: absorbed, delivered, cancelled).
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            InboxDisposition::Absorbed | InboxDisposition::Delivered | InboxDisposition::Cancelled
        )
    }
}

/// Why a delivery was cancelled: the contract value
/// `inbox.disposition.cancel_reasons`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxCancelReason {
    /// A person withdrew it.
    User,
    /// Its time to live passed while it waited.
    Expired,
    /// Its sender's authority was revoked.
    Revoked,
    /// The engine generation it was addressed to ended.
    Closed,
}

/// The engine's answer to one delivery (`inbox_result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxResult {
    /// The delivery's message id.
    pub message_id: String,
    /// Accepted or refused.
    pub outcome: InboxOutcome,
}

/// The native inbox (harness model HC-4 item 2). The engine implements it;
/// the composition root calls it from the socket's control connection or
/// from the 1.x delivery ladder (HC-4 item 5). A message id seen before
/// answers its first outcome again and changes nothing. A lane message is
/// data for the model: it never answers a request and never changes policy
/// (PRD RKT-SF-4).
///
/// `accepted` is durable. HC-4 item 2 lets the sender drop the message text
/// once the outcome is `accepted`, so the implementation appends the
/// delivery's record to the context store before it answers, and answers
/// [`InboxRefusal::StoreUnavailable`] when the store cannot commit it.
pub trait InboxPort {
    /// Accept or refuse one delivery received at `now_unix_ms`, appending
    /// its record to `store` before an `accepted` answer.
    fn deliver(
        &mut self,
        now_unix_ms: u64,
        delivery: InboxDelivery,
        store: &mut dyn ContextStorePort,
    ) -> InboxResult;
}
