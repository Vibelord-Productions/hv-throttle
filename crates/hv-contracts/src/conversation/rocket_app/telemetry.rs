//! Run usage as owner telemetry: tokens only (PRD section 5B.6, RKT-CE-7;
//! hypervibe PR #50, "Run usage").
//!
//! No money and no subscription economics cross `rocket.app/1`: no settled
//! cost, no pool headroom, no paid overflow. Those stay in Lanes'
//! Operations. Every token count is an `Option`, where `None` is unknown and
//! never zero (settings invariant `usage.unknown_as_zero = false`).

use serde::{Deserialize, Serialize};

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
