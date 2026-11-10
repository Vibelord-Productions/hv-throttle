//! Run usage as owner telemetry: tokens only (PRD section 5B.6, RKT-CE-7;
//! hypervibe PR #50, "Run usage"). [`UsageReport`] is the result of
//! `usage/read` and the body of the live-only `usage_updated` event.
//!
//! No money and no subscription economics cross `rocket.app/1`: no settled
//! cost, no pool headroom, no paid overflow. Those stay in Lanes'
//! Operations. Every token count is an `Option`, where `None` is unknown and
//! never zero (settings invariant `usage.unknown_as_zero = false`).

use serde::{Deserialize, Serialize};

use super::ids::ThreadId;
use crate::ident::{BoundedVec, LIST_MAX};
use crate::model::{wire_enum, RequestClass};

/// Token counts of one call, one item or a sum of them. `None` means
/// unknown, never zero.
///
/// The members are those of the feature-free inference port value the
/// engine branch defines (`ports::inference::Usage`); this is the bounded
/// wire form, with every member required on the wire as a number or `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsage {
    /// Input tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub input_tokens: Option<u64>,
    /// Output tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub output_tokens: Option<u64>,
    /// Tokens read from the prompt cache.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cache_read_tokens: Option<u64>,
    /// Tokens written to the prompt cache.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cache_write_tokens: Option<u64>,
    /// Reasoning tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reasoning_tokens: Option<u64>,
}

impl TokenUsage {
    /// Whether every count is known.
    pub fn is_complete(&self) -> bool {
        self.input_tokens.is_some()
            && self.output_tokens.is_some()
            && self.cache_read_tokens.is_some()
            && self.cache_write_tokens.is_some()
            && self.reasoning_tokens.is_some()
    }
}

wire_enum! {
    /// Which usage a report sums (PRD RKT-CE-7, "Usage views": the five
    /// stay distinct).
    pub enum UsageView {
        /// One turn.
        Turn = "turn",
        /// The whole thread so far.
        Cumulative = "cumulative",
        /// The change since the turn before.
        Delta = "delta",
        /// Calls made for delegated helpers.
        Helper = "helper",
        /// Calls made for workflow stages.
        Work = "work",
    }
}

wire_enum! {
    /// How much of the usage a report knows (PRD RKT-CE-7).
    pub enum Coverage {
        /// Every call reported every count.
        Complete = "complete",
        /// Some counts are missing; the sums hold the known part.
        Partial = "partial",
        /// Nothing is known.
        Unknown = "unknown",
    }
}

/// The calls and tokens of one request class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassUsage {
    /// The class (contract value `request_class`).
    pub request_class: RequestClass,
    /// How many calls.
    pub calls: u64,
    /// Their tokens.
    pub tokens: TokenUsage,
}

/// Thousandths in one whole: the scale of
/// [`UsageReport::cache_read_share_permille`].
pub const PERMILLE_WHOLE: u64 = 1_000;

/// Run usage as owner telemetry (hypervibe PR #50, "Run usage": input,
/// output, cache and context tokens and call classes). Tokens only: no
/// settled cost, no pool headroom and no paid overflow. A refresh that
/// fails keeps the last good report with `stale` set and its old
/// `as_of_unix_ms` (PRD section 5B.16: stale data never reads current).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageReport {
    /// The thread.
    pub thread: ThreadId,
    /// Which usage it sums.
    pub view: UsageView,
    /// How much of it is known.
    pub coverage: Coverage,
    /// The sums: complete only under `complete` coverage, otherwise the
    /// known part.
    pub tokens: TokenUsage,
    /// The calls and tokens per request class.
    pub by_class: BoundedVec<ClassUsage, LIST_MAX>,
    /// The active path's size at the last call, in tokens; `None` when
    /// unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub context_used_tokens: Option<u64>,
    /// The thread model's context window, in tokens: the external value
    /// `binding.context_window`; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub context_window: Option<u64>,
    /// The share of input read from the prompt cache, in thousandths, a
    /// diagnostic; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cache_read_share_permille: Option<u32>,
    /// When it was measured, milliseconds since the Unix epoch.
    pub as_of_unix_ms: u64,
    /// Whether the last refresh failed and this is the last good report.
    pub stale: bool,
}
