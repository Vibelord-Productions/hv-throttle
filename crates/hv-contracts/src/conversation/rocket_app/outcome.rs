//! The terminal outcome of a turn (PRD section 5B.17, #928 P0-01).
//!
//! Every turn ends with one typed outcome over five axes: the contract value
//! `exec.outcome_axes` of the Rocket! settings registry, spelled exactly as
//! listed there. No axis stands in for another, and success needs every axis
//! clean (the invariant `outcome.success_requires_all_axes = true`, PRD
//! RKT-RT-12).

use serde::{Deserialize, Serialize};

use crate::ident::Name;
use crate::model::wire_enum;

wire_enum! {
    /// Whether the work ran to its end. Settings registry contract value
    /// `exec.outcome_axes` (PRD section 5B.17, RKT-RT-12).
    pub enum Execution {
        /// Ran to its end.
        Completed = "completed",
        /// Failed.
        Failed = "failed",
        /// Cancelled.
        Cancelled = "cancelled",
        /// Interrupted.
        Interrupted = "interrupted",
    }
}

wire_enum! {
    /// Whether required validation passed. Settings registry contract value
    /// `exec.outcome_axes` (PRD section 5B.17, RKT-RT-12).
    pub enum Validation {
        /// Passed.
        Passed = "passed",
        /// Failed.
        Failed = "failed",
        /// Blocked, for example by a stop hook at its limit.
        Blocked = "blocked",
        /// No validation was required.
        NotRequired = "not_required",
    }
}

wire_enum! {
    /// Whether the journal holds the turn. Settings registry contract value
    /// `exec.outcome_axes` (PRD section 5B.17, RKT-RT-12).
    pub enum Durability {
        /// Committed.
        Durable = "durable",
        /// Committed with a degraded store.
        Degraded = "degraded",
        /// An append failed.
        Failed = "failed",
    }
}

wire_enum! {
    /// Whether the output reached its consumer. Settings registry contract
    /// value `exec.outcome_axes` (PRD section 5B.17, RKT-RT-12).
    pub enum Delivery {
        /// All of it.
        Complete = "complete",
        /// Part of it.
        Partial = "partial",
        /// None of it.
        Failed = "failed",
    }
}

wire_enum! {
    /// Whether every side effect has a known result. Settings registry
    /// contract value `exec.outcome_axes` (PRD section 5B.17, RKT-RT-12).
    pub enum Effects {
        /// Every effect is settled.
        Settled = "settled",
        /// At least one effect's result is unknown (PRD section 5B.20).
        Unresolved = "unresolved",
    }
}

/// The reason of a turn that ended because its engine could no longer run
/// commands: the session that ran this session's commands has ended and no
/// session holds the machine's Work store. The engine writes it as the
/// turn's end reason ([`TurnOutcome::reason`]) and, when the command had not
/// been sent, as the code of the item that failed
/// ([`ErrorBody::code`](super::item::ErrorBody::code)); the engine then
/// ends. A client keys its row on this constant and holds no literal of its
/// own. It is a word in two open names, not a member of a closed list: an
/// older reader shows the item's message and does not know the reason.
pub const EXECUTION_HOLDER_GONE: &str = "execution_holder_gone";

/// The reason of a turn whose reply the provider cut at its output limit
/// (VIBE-3682 item 2): the engine ends the turn with execution completed,
/// delivery partial and this reason, so [`TurnOutcome::is_success`] reads
/// false by its five axes, and makes no second call by itself. It is the
/// word of [`crate::ports::inference::StopReason::OutputLimit`]. Like
/// [`EXECUTION_HOLDER_GONE`] it is a word in an open name: a client keys
/// its row on this constant and holds no literal of its own.
pub const OUTPUT_LIMIT: &str = "output_limit";

/// The reason of a turn whose call the model provider declined (VIBE-3682
/// repair item 2): the provider's stop reason was its refusal
/// ([`crate::ports::inference::StopReason::Refused`]). The engine ends the
/// turn with this reason and an error item of this code that carries the
/// provider's refusal ([`ErrorBody::declined`](super::item::ErrorBody::declined)),
/// and never sends the declined request again by itself. Like
/// [`OUTPUT_LIMIT`] it is a word in an open name: a client keys its row on
/// this constant and holds no literal of its own.
pub const MODEL_DECLINED: &str = "model_declined";

/// A turn's terminal outcome over the five axes, with an optional reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnOutcome {
    /// Execution axis.
    pub execution: Execution,
    /// Required-validation axis.
    pub validation: Validation,
    /// Durability axis.
    pub durability: Durability,
    /// Output-delivery axis.
    pub delivery: Delivery,
    /// Unresolved-effects axis.
    pub effects: Effects,
    /// A snake_case reason, when an axis is not clean (for example
    /// `stream_interrupted`).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reason: Option<Name>,
}

impl TurnOutcome {
    /// Whether every axis is clean: completed, passed or not required,
    /// durable, complete and settled (`outcome.success_requires_all_axes`).
    pub fn is_success(&self) -> bool {
        self.execution == Execution::Completed
            && matches!(
                self.validation,
                Validation::Passed | Validation::NotRequired
            )
            && self.durability == Durability::Durable
            && self.delivery == Delivery::Complete
            && self.effects == Effects::Settled
    }
}
