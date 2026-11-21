//! Threads and turns (PRD section 5B.6: a thread holds turns, a turn holds
//! items).

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, ThreadId, TurnId};
use super::outcome::TurnOutcome;
use crate::ident::{Generation, Label, Name, Revision};
use crate::model::{ModelRef, wire_enum};

/// A thread's metadata. Threads carry their model and effort (PRD RKT-RT-2;
/// Rocket! plan section 5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Thread {
    /// The thread.
    pub id: ThreadId,
    /// Its revision, which a writer names as the one it expects. A turn's
    /// start and a `thread/update` raise it. Three members follow the thread's
    /// events and move without it: `head` (each item's start), `active_turn`
    /// (cleared when its turn ends) and `generation` (each engine incarnation).
    /// So two values of one revision can differ in those members.
    pub revision: Revision,
    /// The engine generation that serves it now. Every value of this type
    /// that an engine hands over names that engine's own generation, also in
    /// a replayed `thread_updated` event whose record an earlier generation
    /// wrote.
    pub generation: Generation,
    /// Its title, once there is one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// The model new turns use, unless a turn names its own.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// The effort new turns use, unless a turn names its own.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
    /// The role the session runs under, a word of the harness's role
    /// vocabulary registered on the `session.role` setting (`control`,
    /// `implement`, `review`, `research`, `mechanical`, `fast`, `oracle`);
    /// `null` when nothing named one, as for a plain `hyper exec` session
    /// (VIBE-3043; the engine fills it at thread start).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role: Option<Name>,
    /// Creation time, milliseconds since the Unix epoch.
    pub created_at_unix_ms: u64,
    /// The head of the active branch of the item tree (PRD RKT-RT-7).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub head: Option<ItemId>,
    /// The turn running now, if any.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub active_turn: Option<TurnId>,
    /// When `thread/archive` archived it, milliseconds since the Unix epoch;
    /// `None` while it is not archived (PRD RKT-RT-7, sessions).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub archived_at_unix_ms: Option<u64>,
    /// Its custom name, unique per principal (PRD section 5B.19, "Custom
    /// names"); a duplicate is refused `session_name_taken` before anything
    /// is written.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub custom_name: Option<Label>,
    /// Where it was forked from; `Some` only on a forked thread (PRD section
    /// 5B.19, "Forks").
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub lineage: Option<Lineage>,
}

/// Where a forked thread came from (PRD section 5B.19, "Forks"). The fork
/// shares the parent's items up to `fork_item` by reference, with their
/// original ids.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    /// The thread forked from.
    pub parent: ThreadId,
    /// The committed boundary the fork snapped to.
    pub fork_item: ItemId,
    /// The parent's writer epoch at the fork (PRD section 5B.19, "Writer
    /// epoch").
    pub parent_writer_epoch: u64,
}

wire_enum! {
    /// Where a turn is.
    pub enum TurnState {
        /// Streaming or working.
        Running = "running",
        /// A steer is queued for the next model call.
        Steering = "steering",
        /// Waiting for an approval answer.
        AwaitingApproval = "awaiting_approval",
        /// Waiting for an input answer.
        AwaitingInput = "awaiting_input",
        /// Suspended with retained state; resumption is explicit.
        Paused = "paused",
        /// Finished normally.
        Completed = "completed",
        /// Interrupted by a person or by an engine restart, and nothing else.
        Interrupted = "interrupted",
        /// Finished with an error.
        Failed = "failed",
        /// Ended on request: the outcome execution was cancelled (a Work
        /// decline or a cancel). Record word 4, R9: a journal that may hold
        /// it carries the session record's word 4.
        Cancelled = "cancelled",
    }
}

/// A turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Turn {
    /// The turn.
    pub id: TurnId,
    /// The thread it belongs to.
    pub thread: ThreadId,
    /// The engine generation it started under.
    pub generation: Generation,
    /// Where it is.
    pub state: TurnState,
    /// Start time, milliseconds since the Unix epoch.
    pub started_at_unix_ms: u64,
    /// End time, milliseconds since the Unix epoch; `None` while it runs.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub completed_at_unix_ms: Option<u64>,
    /// The terminal outcome; `Some` once the turn has ended.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub outcome: Option<TurnOutcome>,
}
