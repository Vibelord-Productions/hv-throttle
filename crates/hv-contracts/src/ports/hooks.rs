//! The hook port: run one hook command node-side and read its outcome
//! (PRD RKT-SF-1, RKT-PL-7; SPEC-TOOLS decision D-T6 and section 6.2).
//!
//! Hooks are commands, so the node executes them, as it executes attempts;
//! the engine drives a run like Work: start, poll, cancel. Which records run
//! for an event and how their outcomes fold (deny first; security and
//! privacy hooks fail closed) belong to `hv-policy`. Hook records reach the
//! engine as a resolved setting whose scope names the layer (proposed
//! `hooks.records`). The test double scripts outcomes per record id; the
//! node's hook executor is another slice's work.

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, LIST_MAX, OperationId, ShortText};
use crate::model::wire_enum;
use crate::ports::policy::Layer;

wire_enum! {
    /// When a hook runs: the proposed contract value `hooks.events`
    /// (SPEC-TOOLS section 11.1; PRD RKT-PL-7).
    pub enum HookEvent {
        /// Before a tool call is admitted.
        PreToolUse = "pre_tool_use",
        /// After a tool call has a result.
        PostToolUse = "post_tool_use",
        /// Before a person's prompt commits.
        UserPromptSubmit = "user_prompt_submit",
        /// When the model ends a turn.
        Stop = "stop",
        /// Before the summary call, after the checkpoint commits.
        PreCompaction = "pre_compaction",
        /// After the validated summary replaces the active span.
        PostCompaction = "post_compaction",
    }
}

wire_enum! {
    /// How a hook fails: the contract value `hooks.classes` (PRD RKT-SF-1).
    /// Security and privacy hooks fail closed; advisory hooks may warn and
    /// continue.
    pub enum HookClass {
        /// Fails closed.
        Security = "security",
        /// Fails closed.
        Privacy = "privacy",
        /// Warns and continues.
        Advisory = "advisory",
        /// Contributes nothing on failure and never vetoes compaction.
        Compaction = "compaction",
    }
}

wire_enum! {
    /// Why compaction runs, shared with `rocket.app/1` (PRD RKT-CM-3).
    pub enum CompactionReason {
        /// The context passed its threshold.
        Threshold = "threshold",
        /// On request (`/compact`).
        Manual = "manual",
        /// A call exceeded the context window: compact, then retry.
        ContextLimit = "context_limit",
    }
}

/// Compaction hook metadata (X9). Span and summary text never cross this port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionInput {
    /// Why compaction runs, using the conversation protocol's vocabulary.
    pub reason: CompactionReason,
    /// The thread's record id.
    pub thread: Id,
    /// The committed pre-compaction branch's head record id.
    pub pre_compaction_head: Id,
    /// The number of items in the span.
    pub item_count: u64,
    /// The span's total bytes.
    pub byte_count: u64,
    /// The pinned constraints' record ids, without their content.
    pub pinned_constraints: BoundedVec<Id, LIST_MAX>,
}

/// One hook, as a resolved setting gives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookRecord {
    /// The record's id.
    pub id: String,
    /// When it runs.
    pub event: HookEvent,
    /// A tool-name glob; `None` matches every tool.
    pub matcher: Option<String>,
    /// The command the node runs, with the event on its standard input.
    pub command: String,
    /// How it fails.
    pub class: HookClass,
    /// How long it may run, in milliseconds.
    pub timeout_ms: u64,
    /// The layer that declared it.
    pub layer: Layer,
}

/// One hook run the engine asks the node for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookRun {
    /// The run's operation id, stable across retries (harness model HC-3
    /// item 7).
    pub operation_id: OperationId,
    /// The [`HookRecord::id`] it runs.
    pub record: String,
    /// The event and what the hook reads.
    pub input: HookInput,
    /// How long it may run, in milliseconds.
    pub timeout_ms: u64,
}

impl HookRun {
    /// The event the run is for: its input's.
    pub fn event(&self) -> HookEvent {
        self.input.event()
    }
}

/// What a hook reads, one variant per event, adjacently tagged (`event`,
/// `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "event",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HookInput {
    /// A tool call before admission.
    PreToolUse {
        /// The tool.
        tool: String,
        /// The arguments, as text.
        arguments: String,
        /// The model's call id.
        call_id: String,
        /// The thread, as text.
        thread: String,
        /// The turn, as text.
        turn: String,
    },
    /// A tool call with its result.
    PostToolUse {
        /// The tool.
        tool: String,
        /// The arguments, as text.
        arguments: String,
        /// The model's call id.
        call_id: String,
        /// The result the model would receive.
        result_text: String,
        /// The exit code, for a command.
        exit_code: Option<i64>,
    },
    /// A person's prompt before it commits.
    UserPromptSubmit {
        /// The prompt.
        text: String,
        /// The thread, as text.
        thread: String,
    },
    /// The end of a turn.
    Stop {
        /// The thread, as text.
        thread: String,
        /// The turn, as text.
        turn: String,
        /// How many stop hooks blocked this turn so far.
        stop_count: u32,
    },
    /// Before the summary call. Only this event accepts a steer.
    PreCompaction(CompactionInput),
    /// After the validated summary is in place. Observation only.
    PostCompaction(CompactionInput),
}

impl HookInput {
    /// The event this input is for.
    pub fn event(&self) -> HookEvent {
        match self {
            HookInput::PreToolUse { .. } => HookEvent::PreToolUse,
            HookInput::PostToolUse { .. } => HookEvent::PostToolUse,
            HookInput::UserPromptSubmit { .. } => HookEvent::UserPromptSubmit,
            HookInput::Stop { .. } => HookEvent::Stop,
            HookInput::PreCompaction(_) => HookEvent::PreCompaction,
            HookInput::PostCompaction(_) => HookEvent::PostCompaction,
        }
    }
}

/// How one hook run ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HookOutcome {
    /// Nothing to say; go on.
    Continue,
    /// An advisory allow: it lifts a question only where policy and the
    /// host's checks pass, and never a denial.
    Allow {
        /// A note for the item.
        note: Option<String>,
    },
    /// Refuse the call or the prompt.
    Deny {
        /// Why.
        reason: String,
    },
    /// Replace the call's arguments; the engine decodes and admits them
    /// again.
    Rewrite {
        /// The new argument text.
        arguments: String,
    },
    /// Keep the turn going with `reason` as a script message (a stop hook).
    Block {
        /// What the model is told.
        reason: String,
    },
    /// A warning for the item's notes.
    Warn {
        /// The warning.
        message: String,
    },
    /// The hook failed.
    Failed {
        /// Why, for a person.
        reason: String,
    },
    /// The hook ran past its timeout.
    TimedOut,
    /// Propose instructions for the summary call, at pre-compaction only.
    /// The engine applies the registered aggregate byte budget (X9).
    Steer {
        /// Non-empty instructions, bounded by the contract text ceiling.
        instructions: ShortText,
    },
}

/// A running hook, as the node names it. Opaque to the engine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HookHandle(pub String);

/// Why the hook port refused a call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HookError {
    /// The node refused the run.
    #[error("refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// The node cannot be reached now.
    #[error("hooks unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
    /// The node knows no such run.
    #[error("hook run not found")]
    NotFound,
}

/// The hook port (SPEC-TOOLS decision D-T6). Every call is synchronous and
/// returns at once; the engine polls [`HookPort::poll`] instead of waiting.
pub trait HookPort {
    /// Start one hook run.
    fn run(&mut self, run: HookRun) -> Result<HookHandle, HookError>;

    /// Read a started run: `None` while it still runs.
    fn poll(&mut self, handle: &HookHandle) -> Result<Option<HookOutcome>, HookError>;

    /// Stop a started run. An acknowledgement does not prove it stopped;
    /// the next poll says.
    fn cancel(&mut self, handle: &HookHandle) -> Result<(), HookError>;
}
