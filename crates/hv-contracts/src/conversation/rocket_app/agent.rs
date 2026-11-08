//! Delegated agents as cards (PRD RKT-UC-9, RKT-RT-14; Rocket! plan line
//! 135, `agent/*`).
//!
//! A delegated agent is a task-owned child of one thread. Its card is the
//! body of an `agent` item on the parent thread and the result of every
//! `agent/*` method. The child's own items live on the child's thread and
//! are never echoed into the parent, which receives exactly one completion
//! item (PRD RKT-RT-14). Run tokens are the only budget the card carries:
//! money budgets are Throttle-held and never cross this protocol.

use serde::{Deserialize, Serialize};

use super::ids::{AgentId, ItemId, ThreadId};
use super::input::BackgroundOwnerState;
use crate::ident::{Name, ShortText};
use crate::model::{Engine, ModelRef, wire_enum};

wire_enum! {
    /// A consequence class: the contract value `consequence_class` (PRD
    /// RKT-UC-11). The class, not the role, governs downgrades.
    pub enum ConsequenceClass {
        /// Rust or tool work with zero inference.
        D0 = "D0",
        /// Disposable presentation, with no authority over dispatch or
        /// acceptance.
        D1 = "D1",
        /// Bounded, independently checkable work behind a typed contract.
        D2 = "D2",
        /// Substantive implementation on a proven model and effort.
        D3 = "D3",
        /// Control and judgment on the required model.
        D4 = "D4",
        /// Independent verification.
        V = "V",
    }
}

wire_enum! {
    /// Where a delegated agent works (PRD RKT-UC-9).
    pub enum Isolation {
        /// In the parent's workspace.
        None = "none",
        /// In its own worktree.
        Worktree = "worktree",
    }
}

/// A delegated agent as its card: the body of an `agent` item and the result
/// of every `agent/*` method (PRD RKT-UC-9, RKT-RT-14).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCard {
    /// The agent.
    pub agent: AgentId,
    /// The thread that spawned it.
    pub parent_thread: ThreadId,
    /// The child's own thread, once started; a client opens it with
    /// `thread/resume`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub thread: Option<ThreadId>,
    /// Its role: a value of the contract value `roles` (`control`,
    /// `implement`, `review`, `research`, `mechanical`, `fast`, `oracle`),
    /// kept a free name because configuration may add roles.
    pub role: Name,
    /// Its consequence class.
    pub consequence: ConsequenceClass,
    /// Its task class, when one was given.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub task_class: Option<Name>,
    /// The engine that runs it.
    pub engine: Engine,
    /// The model it asked for.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub requested_model: Option<ModelRef>,
    /// The model Throttle reports it served, never copied from the
    /// requested one (PRD section 5B.19).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub served_model: Option<ModelRef>,
    /// Where it works.
    pub isolation: Isolation,
    /// Its token budget, when it has one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub budget_tokens: Option<u64>,
    /// Its owner state (contract value `background.owner_state`).
    pub owner_state: BackgroundOwnerState,
    /// When it started, milliseconds since the Unix epoch.
    pub started_at_unix_ms: u64,
    /// When it settled, milliseconds since the Unix epoch.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub completed_at_unix_ms: Option<u64>,
    /// Its one completion item on the parent thread, delivered once; never
    /// manufactured for an agent that stopped or was abandoned.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub completion: Option<ItemId>,
    /// Its rationale summary (PRD section 5B.19).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub rationale: Option<ShortText>,
    /// The bounded retries it used (setting
    /// `tokenomics.models.max_helper_attempts`, read at run time).
    pub attempts: u32,
}
