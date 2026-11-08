//! Workflow runs, stages and plan cards (PRD section 5B.10, RKT-UC-20;
//! Rocket! plan line 135, `workflow/*`).
//!
//! Work owns every workflow transition and every attempt (decision A21,
//! negative gate N15). These types are views: the engine forwards what Work
//! reports and never decides a state itself. A plan card carries the typed
//! members the plan fixes; its economics block (per pool before and after,
//! included versus paid) is subscription economics, which never crosses
//! this protocol, and Lanes renders it beside the card from its own sources.
//! For the same reason a run view names no capacity or budget constraint.

use serde::{Deserialize, Serialize};

use super::agent::ConsequenceClass;
use super::ids::{AgentId, ItemId, RunId, ThreadId};
use super::outcome::TurnOutcome;
use crate::ident::{BoundedVec, Id, LIST_MAX, Label, Name, PAGE_MAX_ITEMS, Revision, ShortText};
use crate::model::{ModelRef, wire_enum};

wire_enum! {
    /// Where a workflow run is. Proposed words, owner `hv-work` (decision
    /// A05). A cancel fences dispatch and waits for every owner before the
    /// run reads `cancelled` (TI INT-15).
    pub enum WorkflowRunState {
        /// Planned, not started.
        Planned = "planned",
        /// Running.
        Running = "running",
        /// Paused.
        Paused = "paused",
        /// Cancel requested; waiting for owners.
        Cancelling = "cancelling",
        /// Completed.
        Completed = "completed",
        /// Failed.
        Failed = "failed",
        /// Cancelled.
        Cancelled = "cancelled",
    }
}

/// What starts a run: a saved script, a library template or a composed goal
/// (Rocket! plan, `/ultracode`). Adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WorkflowSource {
    /// A saved script under `.rocket/workflows/`.
    Script {
        /// The script's path, relative to `.rocket/workflows/`.
        path: Label,
    },
    /// A library template; a template-covered goal plans with no model
    /// call.
    Template {
        /// The template.
        name: Name,
    },
    /// A goal to compose a plan for: `/ultracode [@preset:<name>:] <goal>`.
    Goal {
        /// The goal.
        text: ShortText,
        /// The preset, when one is named.
        #[serde(deserialize_with = "crate::ident::nullable")]
        preset: Option<Name>,
    },
}

/// The projection of one run as Work reports it (PRD section 5B.10;
/// section 5B.20, "Workflow revisions"): the result of every `workflow/*`
/// method and the body of the `workflow_updated` event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRunView {
    /// The run.
    pub run: RunId,
    /// The thread that started it.
    pub thread: ThreadId,
    /// Where it is.
    pub state: WorkflowRunState,
    /// The current plan item.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub plan: Option<ItemId>,
    /// The plan's revision.
    pub plan_revision: Revision,
    /// Its stages, in ordinal order.
    pub stages: BoundedVec<WorkflowStageBody, PAGE_MAX_ITEMS>,
    /// When it started, milliseconds since the Unix epoch.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub started_at_unix_ms: Option<u64>,
    /// When it ended, milliseconds since the Unix epoch.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub completed_at_unix_ms: Option<u64>,
    /// Its five-axis outcome once it ended (PRD section 5B.17: every turn,
    /// run and exec ends with one).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub outcome: Option<TurnOutcome>,
    /// The run it was edited or resumed from.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub lineage: Option<RunId>,
}

wire_enum! {
    /// Where a workflow stage is. Proposed words, owner `hv-work`.
    pub enum StageState {
        /// Waiting for its prerequisites.
        Pending = "pending",
        /// Running.
        Running = "running",
        /// Its mandatory verifier is running.
        Verifying = "verifying",
        /// Completed and verified.
        Completed = "completed",
        /// Failed.
        Failed = "failed",
        /// Blocked, for example on an approval.
        Blocked = "blocked",
        /// Cancelled.
        Cancelled = "cancelled",
        /// Skipped.
        Skipped = "skipped",
    }
}

/// One stage of a run (PRD section 5B.10, "Stage graph"): the body of a
/// `workflow_stage` item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStageBody {
    /// The run.
    pub run: RunId,
    /// The stage's ordinal, assigned by the kernel at call time; it
    /// identifies the call.
    pub ordinal: u64,
    /// The stage's name.
    pub name: Label,
    /// Its consequence class.
    pub consequence: ConsequenceClass,
    /// Its task class, when one was given.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub task_class: Option<Name>,
    /// Its role, when it names one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role: Option<Name>,
    /// The selected model and effort, once chosen.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub candidate: Option<ModelRef>,
    /// Where it is.
    pub state: StageState,
    /// The ordinals it waits for.
    pub prerequisites: BoundedVec<u64, LIST_MAX>,
    /// Its mandatory verifier's name.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub verifier: Option<Label>,
    /// Its decision receipt (PRD RKT-UC-10), opaque.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub receipt: Option<Id>,
    /// Its reasoning digest (PRD section 5B.19: workflow journals store a
    /// reasoning digest per stage).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reasoning_digest: Option<ShortText>,
    /// The agent running it, when one is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub agent: Option<AgentId>,
}

/// A plan card (Rocket! plan, "Present"; PRD RKT-UC-20): the body of a
/// `plan` item. It is awaiting input until it is run or dismissed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanBody {
    /// The run, once the plan runs; `None` while it is only proposed.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub run: Option<RunId>,
    /// The plan's revision (PRD section 5B.20, "Workflow revisions").
    pub revision: Revision,
    /// The goal.
    pub goal: ShortText,
    /// The low estimate, in turns.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub estimate_low_turns: Option<u64>,
    /// The high estimate, in turns.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub estimate_high_turns: Option<u64>,
    /// The confidence word. Proposed words, pending PRD RKT-UC-20.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub confidence: Option<Name>,
    /// The stages, in order.
    pub stages: BoundedVec<PlanStage, PAGE_MAX_ITEMS>,
    /// The names of the alternatives (contract value
    /// `ultracode.card.alternatives`: the leaner and the more thorough one).
    pub alternatives: BoundedVec<Label, LIST_MAX>,
    /// The risks.
    pub risks: BoundedVec<ShortText, LIST_MAX>,
    /// Where the script is saved, under `.rocket/workflows/`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub script_path: Option<Label>,
}

/// One stage of a plan card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStage {
    /// The stage's ordinal.
    pub ordinal: u64,
    /// Its name.
    pub name: Label,
    /// Its consequence class.
    pub consequence: ConsequenceClass,
    /// The selected model and effort, when chosen.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub candidate: Option<ModelRef>,
    /// Why the selector chose it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub receipt_reason: Option<ShortText>,
    /// The candidates it rejected.
    pub rejected: BoundedVec<ModelRef, LIST_MAX>,
}
