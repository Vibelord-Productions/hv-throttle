//! Items: the units of a thread's log (PRD section 5B.6; section 5B.22
//! rule 2, the presentation model).
//!
//! A thread holds turns and a turn holds items. Items form a tree: each
//! records its parent. Every item records its engine, its requested and
//! served model reference, the request class of the call that produced it,
//! its observed token usage and its timing (PRD RKT-RT-7, section 5B.6).
//! There are eighteen item kinds (PRD section 5B.6, section 5B.22 rule 2):
//! message, reasoning, tool, file change, approval and error; an inline
//! terminal block; a delegated agent's card, a workflow stage and a plan
//! card; the context tree's checkpoint, compaction, context edit, label,
//! branch summary, reasoning omission and durable artifact handle; and the
//! Result card of a Work result (J8, agreed with Lanes on 8 November).
//!
//! Large content lives in the engine and is read in pages (section 5B.22
//! rule 4). [`BodyKind`] names the expandable body kinds of rule 2,
//! [`ContentRef`] is content held by reference, [`TableBody`] is a small
//! inline table, and [`PagePart`] names which content of an item `item/page`
//! reads.

use serde::{Deserialize, Serialize};

use super::agent::AgentCard;
use super::commission::CommissionCard;
use super::ids::{ItemId, RequestId, ThreadId, TurnId};
use super::input::BackgroundOwnerState;
use super::request::{DecisionKind, OptionRole, WithdrawnCode};
use super::result::ResultCard;
use super::telemetry::TokenUsage;
use super::workflow::{PlanBody, WorkflowStageBody};
use crate::ident::{
    BoundedVec, Content, Digest, Generation, Id, LIST_MAX, Label, Name, OperationId, Revision,
    ShortText, TABLE_COLUMNS_MAX,
};
use crate::model::{
    Engine, GrantScope, ModelRef, ReasoningForm, RequestClass, RiskFlag, wire_enum,
};
use crate::package::PackageId;
use crate::upload::UploadRef;

/// An action id a client may offer for an item (PRD section 5B.22 rule 2:
/// "the action ids it offers"). Action ids are strings, not behaviour.
pub type ActionId = Name;

/// Expand an item's body. Offered by most kinds; the presentation
/// declaration says which.
pub const ACTION_ITEM_EXPAND: &str = "item.expand";
/// Copy an item's text. Offered by most kinds; the presentation
/// declaration says which.
pub const ACTION_ITEM_COPY: &str = "item.copy";
/// Answer the server request an approval item shows. Offered on approvals.
pub const ACTION_APPROVAL_ANSWER: &str = "approval.answer";
/// Edit a past item and continue from the edit (PRD RKT-CM-11).
pub const ACTION_ITEM_EDIT: &str = "item.edit";
/// Restore the workspace and the thread to an item (PRD RKT-CM-11).
pub const ACTION_ITEM_RESTORE: &str = "item.restore";
/// Fork a new thread at an item (PRD RKT-CM-11, section 5B.19 "Forks").
pub const ACTION_ITEM_FORK_HERE: &str = "item.fork_here";
/// Label an item (PRD RKT-CM-11).
pub const ACTION_ITEM_LABEL: &str = "item.label";
/// Leave an item out of model context; the original stays (PRD RKT-CM-10).
pub const ACTION_CONTEXT_OMIT: &str = "context.omit";
/// Replace an item in model context; the original stays (PRD RKT-CM-10).
pub const ACTION_CONTEXT_REPLACE: &str = "context.replace";
/// Pin an item in model context (PRD RKT-CM-10).
pub const ACTION_CONTEXT_PIN: &str = "context.pin";
/// Undo a context edit (PRD RKT-CM-10).
pub const ACTION_CONTEXT_RESTORE: &str = "context.restore";
/// Open a durable artifact handle (PRD RKT-CE-6, level 3 of the tool output
/// ladder).
pub const ACTION_ARTIFACT_OPEN: &str = "artifact.open";
/// Focus an inline terminal block (PRD RKT-TL-6; section 5B.22 rule 9).
pub const ACTION_PTY_FOCUS: &str = "pty.focus";
/// Detach from a focused terminal block.
pub const ACTION_PTY_DETACH: &str = "pty.detach";
/// Send a running command to the background with a monitor.
pub const ACTION_PTY_BACKGROUND: &str = "pty.background";
/// Reattach to a background command.
pub const ACTION_PTY_REATTACH: &str = "pty.reattach";
/// Open a terminal block in its own tile, where a host offers one.
pub const ACTION_PTY_OPEN_TILE: &str = "pty.open_tile";
/// Open a delegated agent's own thread (PRD RKT-UC-9).
pub const ACTION_AGENT_OPEN: &str = "agent.open";
/// Send a delegated agent a message.
pub const ACTION_AGENT_SEND: &str = "agent.send";
/// Wait for a delegated agent to settle.
pub const ACTION_AGENT_WAIT: &str = "agent.wait";
/// Interrupt a delegated agent.
pub const ACTION_AGENT_INTERRUPT: &str = "agent.interrupt";
/// Resume a workflow run.
pub const ACTION_WORKFLOW_RESUME: &str = "workflow.resume";
/// Cancel a workflow run.
pub const ACTION_WORKFLOW_CANCEL: &str = "workflow.cancel";
/// Save a workflow run's script.
pub const ACTION_WORKFLOW_SAVE: &str = "workflow.save";
/// Run a plan card (its Enter; Rocket! plan, "Present").
pub const ACTION_PLAN_RUN: &str = "plan.run";
/// Edit a plan card (its `e`).
pub const ACTION_PLAN_EDIT: &str = "plan.edit";
/// Save a plan card's script (its `s`).
pub const ACTION_PLAN_SAVE: &str = "plan.save";
/// Dismiss a plan card (its Esc).
pub const ACTION_PLAN_DISMISS: &str = "plan.dismiss";
/// Expand a reasoning digest to its full text (PRD RKT-CM-6).
pub const ACTION_REASONING_EXPAND: &str = "reasoning.expand";

/// Every action id, sorted. An item offers only ids from this list.
pub const ACTION_IDS: &[&str] = &[
    ACTION_AGENT_INTERRUPT,
    ACTION_AGENT_OPEN,
    ACTION_AGENT_SEND,
    ACTION_AGENT_WAIT,
    ACTION_APPROVAL_ANSWER,
    ACTION_ARTIFACT_OPEN,
    ACTION_CONTEXT_OMIT,
    ACTION_CONTEXT_PIN,
    ACTION_CONTEXT_REPLACE,
    ACTION_CONTEXT_RESTORE,
    ACTION_ITEM_COPY,
    ACTION_ITEM_EDIT,
    ACTION_ITEM_EXPAND,
    ACTION_ITEM_FORK_HERE,
    ACTION_ITEM_LABEL,
    ACTION_ITEM_RESTORE,
    ACTION_PLAN_DISMISS,
    ACTION_PLAN_EDIT,
    ACTION_PLAN_RUN,
    ACTION_PLAN_SAVE,
    ACTION_PTY_BACKGROUND,
    ACTION_PTY_DETACH,
    ACTION_PTY_FOCUS,
    ACTION_PTY_OPEN_TILE,
    ACTION_PTY_REATTACH,
    ACTION_REASONING_EXPAND,
    ACTION_WORKFLOW_CANCEL,
    ACTION_WORKFLOW_RESUME,
    ACTION_WORKFLOW_SAVE,
];

wire_enum! {
    /// An item's lifecycle status. Each status is shown as a glyph and a
    /// word, never by colour alone (PRD section 5B.22 rule 2; design system
    /// `vocabulary.md`, "Status sets").
    pub enum ItemStatus {
        /// Started, no content yet.
        Pending = "pending",
        /// Streaming or executing.
        Running = "running",
        /// Finished normally.
        Completed = "completed",
        /// Finished with an error.
        Failed = "failed",
        /// Cut before it finished; its durable prefix is kept (PRD section
        /// 5B.17, "Stream cut mid-response").
        Interrupted = "interrupted",
        /// Stopped at a person's request.
        Cancelled = "cancelled",
        /// A person denied the call or answered with an edit.
        Denied = "denied",
        /// Refused by policy (PRD RKT-SF-1).
        Refused = "refused",
        /// The served model differs from the pin; not accepted (PRD section
        /// 5B.17).
        Substituted = "substituted",
        /// Waiting for an approval answer.
        AwaitingApproval = "awaiting_approval",
        /// Waiting for an input answer.
        AwaitingInput = "awaiting_input",
    }
}

impl ItemStatus {
    /// Whether the item is finished: completed, failed, interrupted, refused
    /// or substituted. An `item_completed` event carries one of these.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ItemStatus::Completed
                | ItemStatus::Failed
                | ItemStatus::Interrupted
                | ItemStatus::Cancelled
                | ItemStatus::Denied
                | ItemStatus::Refused
                | ItemStatus::Substituted
        )
    }
}

wire_enum! {
    /// An item's kind: the `kind` tag of [`ItemBody`].
    pub enum ItemKind {
        /// A message from you, the assistant or the system.
        Message = "message",
        /// Model reasoning.
        Reasoning = "reasoning",
        /// A tool call and its result.
        Tool = "tool",
        /// A file change.
        FileChange = "file_change",
        /// An approval prompt.
        Approval = "approval",
        /// An error.
        Error = "error",
        /// An inline terminal block on the thread's persistent shell.
        PtyBlock = "pty_block",
        /// A delegated agent's card.
        Agent = "agent",
        /// A workflow stage.
        WorkflowStage = "workflow_stage",
        /// A plan card.
        Plan = "plan",
        /// A rewind point.
        Checkpoint = "checkpoint",
        /// A compaction of a span of the active path.
        Compaction = "compaction",
        /// An edit of model context.
        ContextEdit = "context_edit",
        /// A label on an item.
        Label = "label",
        /// The summary of a branch that was left.
        BranchSummary = "branch_summary",
        /// Opaque reasoning left out of a call, and why.
        Omission = "omission",
        /// A durable handle to a spill or an artifact.
        Artifact = "artifact",
        /// A Work result to accept or reject: the item form of a
        /// `work/result` request.
        Result = "result",
        /// A commission to commit or revise: the item form of a
        /// `work/commission` request (S15).
        Commission = "commission",
        /// An inline explainer the agent wrote (VIBE-3726, the coordinator's
        /// ruling A5): static markup drawn in a sandboxed frame, with a text
        /// fallback every view can draw.
        Explainer = "explainer",
    }
}

wire_enum! {
    /// Who wrote a message.
    pub enum MessageRole {
        /// The person driving the thread.
        You = "you",
        /// The model.
        Assistant = "assistant",
        /// The engine.
        System = "system",
    }
}

wire_enum! {
    /// What an approval item asks about. The approval item is the item form
    /// of every server request (PRD section 5B.12, "Server requests"),
    /// including `input/request` and `mcp/elicitation`, except `work/result`,
    /// whose item form is the Result card ([`ResultCard`]).
    pub enum ApprovalKind {
        /// Running a command.
        Command = "command",
        /// Changing a file.
        FileChange = "file_change",
        /// Granting a tool permission.
        Permissions = "permissions",
        /// Answering a question (`input/request`).
        Input = "input",
        /// Filling in an MCP server's form (`mcp/elicitation`).
        Elicitation = "elicitation",
    }
}

impl ApprovalKind {
    /// The kind of the decision Lanes shows for it (final decision field
    /// list, 8 November): a command, file change or permission is
    /// `permission`, a question is `question`, an elicitation is `input`.
    pub fn decision_kind(self) -> DecisionKind {
        match self {
            ApprovalKind::Command | ApprovalKind::FileChange | ApprovalKind::Permissions => {
                DecisionKind::Permission
            }
            ApprovalKind::Input => DecisionKind::Question,
            ApprovalKind::Elicitation => DecisionKind::Input,
        }
    }
}

wire_enum! {
    /// An answer to an approval (design system `vocabulary.md`: "Allow once ·
    /// Allow always · Deny · Edit"). Each is an option of the decision, and
    /// its wire spelling is the option's id. Cancel (Esc) is a local dismiss
    /// that leaves the request open: it is never an option and never a
    /// withdrawal (approvals identity, confirmed with Lanes on 8 November).
    pub enum ApprovalDecision {
        /// Allow this once. The single-key answer, in Rocket! and in the
        /// Lanes directory, binds to this option by its id, never by its
        /// role; which key it is belongs to each client's keymap.
        AllowOnce = "allow_once",
        /// Allow this and the same request from now on: this exact call, for
        /// this session (the shell card's "always"). It needs an explicit
        /// selection: never a single key and never the fallback.
        AllowAlways = "allow_always",
        /// Refuse.
        Deny = "deny",
        /// Edit the request before it runs, where an editor exists.
        Edit = "edit",
        /// Allow this tool, any arguments, for this session (VIBE-3724). A
        /// standing answer: armed by its key and applied only by one more key
        /// on the same card, never the fallback.
        AllowTool = "allow_tool",
        /// Allow every built-in tool for this session (VIBE-3724): every
        /// `contained` call, never one that starts a process or a run,
        /// outlives the session, or is opaque (a plugin tool). A standing
        /// answer, as [`ApprovalDecision::AllowTool`].
        AllowAllTools = "allow_all_tools",
    }
}

impl ApprovalDecision {
    /// The option's role on the decision: `allow_once` and `allow_always`
    /// approve, `deny` rejects, `edit` is custom.
    pub fn role(self) -> OptionRole {
        match self {
            ApprovalDecision::AllowOnce
            | ApprovalDecision::AllowAlways
            | ApprovalDecision::AllowTool
            | ApprovalDecision::AllowAllTools => OptionRole::Approve,
            ApprovalDecision::Deny => OptionRole::Reject,
            ApprovalDecision::Edit => OptionRole::Custom,
        }
    }

    /// The option's id: the wire spelling. A key binds to an option by this
    /// id, never by its role.
    pub fn option_id(self) -> Name {
        super::request::option_id(crate::model::WireEnum::wire(self))
    }

    /// Whether the answer stands past this call: `allow_always`,
    /// `allow_tool` or `allow_all_tools`. Only a terminal's connection may
    /// answer one ([`super::rpc::STANDING_ANSWER_FROM_VIEW`]).
    pub fn is_standing(self) -> bool {
        matches!(
            self,
            ApprovalDecision::AllowAlways
                | ApprovalDecision::AllowTool
                | ApprovalDecision::AllowAllTools
        )
    }

    /// The options an approval offers when its request names no offered set:
    /// the four answers of `rocket.app/1` before VIBE-3724.
    pub const V1_OFFER: [ApprovalDecision; 4] = [
        ApprovalDecision::AllowOnce,
        ApprovalDecision::AllowAlways,
        ApprovalDecision::Deny,
        ApprovalDecision::Edit,
    ];
}

wire_enum! {
    /// The outcome of an MCP tool call: the contract value
    /// `mcp.call_outcome` (PRD RKT-TL-2).
    pub enum McpCallOutcome {
        /// A result.
        Result = "result",
        /// The tool reported an error.
        ToolError = "tool_error",
        /// The result did not match the tool's output schema.
        SchemaFailure = "schema_failure",
        /// The tool reported an error in a malformed shape.
        ToolErrorMalformed = "tool_error_malformed",
        /// Not known.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Who retried a call last: the contract value `attempt.owner` (PRD
    /// RKT-CE-8, RKT-MP-3). The registry's `missing` word is
    /// `unattributed`.
    pub enum AttemptOwner {
        /// Throttle retried it.
        Throttle = "throttle",
        /// A compatibility client retried it.
        CompatClient = "compat_client",
        /// Rocket!'s engine retried it.
        RocketEngine = "rocket_engine",
        /// A retry happened and no owner is attributed.
        Unattributed = "unattributed",
    }
}

/// One item of a thread (Rocket! plan section 5 item metadata; PRD RKT-RT-7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// The item.
    pub id: ItemId,
    /// The thread it belongs to.
    pub thread: ThreadId,
    /// The turn it belongs to.
    pub turn: TurnId,
    /// Its parent in the item tree; `None` only for a turn's first item.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub parent: Option<ItemId>,
    /// The engine that produced it.
    pub engine: Engine,
    /// The model the engine asked for; `None` for items no model produced.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub requested_model: Option<ModelRef>,
    /// The model Throttle reports it served; `None` until reported, and
    /// never copied from the requested one (PRD section 5B.19).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub served_model: Option<ModelRef>,
    /// The class of the call that produced it (contract value
    /// `request_class`, PRD section 5B.6, RKT-CE-1); `None` for items no
    /// model produced.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_class: Option<RequestClass>,
    /// Its observed tokens and Throttle join keys (PRD section 5B.6,
    /// RKT-CE-7); `None` until reported or for items no model produced.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub usage: Option<ItemUsage>,
    /// Start time, milliseconds since the Unix epoch.
    pub started_at_unix_ms: u64,
    /// End time, milliseconds since the Unix epoch; `None` while pending or
    /// running.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub completed_at_unix_ms: Option<u64>,
    /// Lifecycle status.
    pub status: ItemStatus,
    /// The action ids this item offers.
    pub actions: BoundedVec<ActionId, LIST_MAX>,
    /// The kind and its body: `{"kind": ..., "body": {...}}`.
    pub body: ItemBody,
    /// A small model's one-line summary of the work stretch this item ends
    /// (VIBE-3726's record word; the coordinator's ruling A6): carried by the
    /// stretch's LAST call, naming its FIRST call, a stretch and a call as
    /// the shared client-rules table `crates/hv-contracts/conformance/
    /// client-rules/stretch.json` defines them; this text states no rule of
    /// its own. Absent when there is no summary (off, failed, slow, over the
    /// cap); never written as `null`. Written once, after the stretch closed,
    /// by a second `item_completed` that only adds it
    /// ([`completed_amendment`]).
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stretch_summary: Option<StretchSummary>,
}

/// A work stretch's summary (VIBE-3726): one plain line, never markup, a
/// link or an act, and never fed to any model or tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StretchSummary {
    /// The model's line.
    pub text: Label,
    /// The stretch's first call.
    pub first_item: ItemId,
    /// The auxiliary call that wrote it; its call record's request class is
    /// `summary`.
    pub summary_call: OperationId,
}

/// Whether `next`, a second `item_completed` for the item `prev` completed,
/// is an admitted amendment (VIBE-3726): it may differ from `prev` ONLY by
/// adding a [`StretchSummary`] where `prev` had none, and every other member
/// and the item's identity stay equal. The engine asks it before it emits.
pub fn completed_amendment(prev: &Item, next: &Item) -> bool {
    if prev.stretch_summary.is_some() || next.stretch_summary.is_none() {
        return false;
    }
    let mut stripped = next.clone();
    stripped.stretch_summary = None;
    &stripped == prev
}

/// An item's kind and body, adjacently tagged (`kind`, `body`).
///
/// A tool item is the most common kind and the largest since record word 6
/// (`ToolBody.refused_by` and `.mention`); boxing it would add an allocation
/// to every tool item decoded, folded and stored, so the size is kept, as
/// the crate's other wire enums keep theirs (`contribution`, `session_list`).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ItemBody {
    /// A message.
    Message(MessageBody),
    /// Reasoning.
    Reasoning(ReasoningBody),
    /// A tool call.
    Tool(ToolBody),
    /// A file change.
    FileChange(FileChangeBody),
    /// An approval.
    Approval(ApprovalBody),
    /// An error.
    Error(ErrorBody),
    /// An inline terminal block.
    PtyBlock(PtyBlockBody),
    /// A delegated agent's card.
    Agent(AgentCard),
    /// A workflow stage.
    WorkflowStage(WorkflowStageBody),
    /// A plan card.
    Plan(PlanBody),
    /// A rewind point.
    Checkpoint(CheckpointBody),
    /// A compaction.
    Compaction(CompactionBody),
    /// A context edit.
    ContextEdit(ContextEditBody),
    /// A label.
    Label(LabelBody),
    /// A branch summary.
    BranchSummary(BranchSummaryBody),
    /// A reasoning omission.
    Omission(OmissionBody),
    /// An artifact handle.
    Artifact(ArtifactBody),
    /// A Result card.
    Result(ResultCard),
    /// A commission card (S15): the `/hypercode` draft, committed or
    /// superseded.
    Commission(CommissionCard),
    /// An inline explainer (VIBE-3726): static markup under its caps, with a
    /// text fallback that the terminal and every other view draw.
    Explainer(ExplainerBody),
}

impl ItemBody {
    /// The body's kind.
    pub fn kind(&self) -> ItemKind {
        match self {
            ItemBody::Message(_) => ItemKind::Message,
            ItemBody::Reasoning(_) => ItemKind::Reasoning,
            ItemBody::Tool(_) => ItemKind::Tool,
            ItemBody::FileChange(_) => ItemKind::FileChange,
            ItemBody::Approval(_) => ItemKind::Approval,
            ItemBody::Error(_) => ItemKind::Error,
            ItemBody::PtyBlock(_) => ItemKind::PtyBlock,
            ItemBody::Agent(_) => ItemKind::Agent,
            ItemBody::WorkflowStage(_) => ItemKind::WorkflowStage,
            ItemBody::Plan(_) => ItemKind::Plan,
            ItemBody::Checkpoint(_) => ItemKind::Checkpoint,
            ItemBody::Compaction(_) => ItemKind::Compaction,
            ItemBody::ContextEdit(_) => ItemKind::ContextEdit,
            ItemBody::Label(_) => ItemKind::Label,
            ItemBody::BranchSummary(_) => ItemKind::BranchSummary,
            ItemBody::Omission(_) => ItemKind::Omission,
            ItemBody::Artifact(_) => ItemKind::Artifact,
            ItemBody::Result(_) => ItemKind::Result,
            ItemBody::Commission(_) => ItemKind::Commission,
            ItemBody::Explainer(_) => ItemKind::Explainer,
        }
    }
}

/// A message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MessageBodyWire")]
pub struct MessageBody {
    /// The observed controls of the call that produced this reply.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub controls: Option<ReplyControls>,
    /// Who wrote it.
    pub role: MessageRole,
    /// Its text, or its first chunk; `None` while the first delta is pending.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub text: Option<Content>,
    /// Whether the text is longer than this chunk and must be paged.
    pub truncated: bool,
    /// The files a person attached, as references to stored copies in the
    /// uploads place (row 5c-18; record word 4, R11): never their bytes,
    /// their content or a local path, and only files whose upload finished.
    /// Absent when there are none, and in a record written before word 4;
    /// never written as `null` or as an empty list (one state, one form: a
    /// present empty list is refused).
    #[serde(
        default,
        deserialize_with = "some_attachments",
        skip_serializing_if = "no_attachments"
    )]
    pub attachments: BoundedVec<UploadRef, MESSAGE_ATTACHMENTS_MAX>,
    /// Which part of the reply an assistant message is: commentary while
    /// the turn works, or the turn's answer, written from the engine's own
    /// finish branch (VIBE-3726's record word; the coordinator's ruling A1).
    /// Absent when there is no fact and on every other role; never written as
    /// `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub part: Option<MessagePart>,
}

/// The wire form of a [`MessageBody`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageBodyWire {
    /// The observed controls of the call that produced this reply.
    #[serde(deserialize_with = "crate::ident::nullable")]
    controls: Option<ReplyControls>,
    /// Who wrote it.
    role: MessageRole,
    /// Its text, or its first chunk; `None` while the first delta is pending.
    #[serde(deserialize_with = "crate::ident::nullable")]
    text: Option<Content>,
    /// Whether the text is longer than this chunk and must be paged.
    truncated: bool,
    /// The files a person attached, as references to stored copies in the
    /// uploads place (row 5c-18; record word 4, R11): never their bytes,
    /// their content or a local path, and only files whose upload finished.
    /// Absent when there are none, and in a record written before word 4;
    /// never written as `null` or as an empty list (one state, one form: a
    /// present empty list is refused).
    #[serde(
        default,
        deserialize_with = "some_attachments",
        skip_serializing_if = "no_attachments"
    )]
    attachments: BoundedVec<UploadRef, MESSAGE_ATTACHMENTS_MAX>,
    #[serde(default, deserialize_with = "crate::ident::present")]
    part: Option<MessagePart>,
}

impl TryFrom<MessageBodyWire> for MessageBody {
    type Error = &'static str;

    fn try_from(wire: MessageBodyWire) -> Result<MessageBody, &'static str> {
        if wire.part.is_some() && wire.role != MessageRole::Assistant {
            return Err("only an assistant message names its part");
        }
        Ok(MessageBody {
            controls: wire.controls,
            role: wire.role,
            text: wire.text,
            truncated: wire.truncated,
            attachments: wire.attachments,
            part: wire.part,
        })
    }
}

wire_enum! {
    /// Which part of a reply an assistant message is (VIBE-3726).
    pub enum MessagePart {
        /// Words while the turn works.
        Commentary = "commentary",
        /// The turn's answer.
        Answer = "answer",
    }
}

/// The most files one message attaches (record word 4, R11). The per-file
/// byte limit is the uploads place's setting, not a record bound.
pub const MESSAGE_ATTACHMENTS_MAX: usize = 32;

fn no_attachments(attachments: &BoundedVec<UploadRef, MESSAGE_ATTACHMENTS_MAX>) -> bool {
    attachments.is_empty()
}

/// Read a present `attachments` member: a list of one or more references. An
/// empty list is refused, since "none" is written as absence.
fn some_attachments<'de, D>(
    deserializer: D,
) -> Result<BoundedVec<UploadRef, MESSAGE_ATTACHMENTS_MAX>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let attachments = BoundedVec::<UploadRef, MESSAGE_ATTACHMENTS_MAX>::deserialize(deserializer)?;
    if attachments.is_empty() {
        return Err(serde::de::Error::custom(
            "attachments: none is written as absence, never as an empty list",
        ));
    }
    Ok(attachments)
}

/// Controls sent, withheld, or unreported by the reply's inference call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyControls {
    /// Controls reported as forwarded.
    pub forwarded:
        BoundedVec<crate::ports::inference::Control, { crate::ports::inference::CONTROLS_MAX }>,
    /// Controls refused, with their typed reasons.
    pub refused: BoundedVec<
        crate::ports::inference::RefusedControl,
        { crate::ports::inference::CONTROLS_MAX },
    >,
    /// Controls withheld, with their reasons and policy identifiers.
    pub stripped: BoundedVec<
        crate::ports::inference::StrippedControl,
        { crate::ports::inference::CONTROLS_MAX },
    >,
    /// Requested controls absent from the receipt.
    pub unknown:
        BoundedVec<crate::ports::inference::Control, { crate::ports::inference::CONTROLS_MAX }>,
}

/// Where reasoning came from (PRD section 5B.19: reasoning keeps its origin).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningOrigin {
    /// The provider that produced it.
    pub provider: Name,
    /// The model that produced it.
    pub model: Name,
    /// The engine that carried it.
    pub engine: Engine,
}

/// Reasoning (PRD section 5B.19, RKT-CM-6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningBody {
    /// Readable, summary or opaque.
    pub form: ReasoningForm,
    /// Its origin.
    pub origin: ReasoningOrigin,
    /// Readable or summary text; always `None` for opaque reasoning.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub text: Option<Content>,
    /// For opaque reasoning only, the size of the stored block. The block
    /// itself never crosses the wire (RKT-CM-6).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub opaque_bytes: Option<u64>,
    /// For opaque reasoning only, Throttle's reasoning scope token (T12).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reasoning_scope: Option<Name>,
}

/// A tool call and the first chunk of its result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolBody {
    /// The tool.
    pub tool: Name,
    /// The one-line form: the command or an arguments digest.
    pub summary: Label,
    /// The model's call id.
    pub call_id: Id,
    /// The first chunk of the result.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub output: Option<Content>,
    /// The exit code, when the tool ran a process.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub exit_code: Option<i64>,
    /// How long it ran, in milliseconds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub duration_ms: Option<u64>,
    /// Whether the output is longer than this chunk and must be paged.
    pub truncated: bool,
    /// The work attempt id, when the tool ran as work (decision A21).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub attempt: Option<Id>,
    /// For an MCP tool, the call's outcome (contract value
    /// `mcp.call_outcome`); `None` for a native tool.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub mcp_outcome: Option<McpCallOutcome>,
    /// The exact structured extraction of the output, as an inline table
    /// (PRD RKT-CE-6, level 1 of the tool output ladder).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub structured: Option<TableBody>,
    /// Who retried the call last, when a retry happened (contract value
    /// `attempt.owner`, PRD RKT-CE-8).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub attempt_owner: Option<AttemptOwner>,
    /// Where the tool comes from: built in, or a package's generation
    /// (record word 4, R6; hypervibe-plugins). Absent when not reported, and
    /// in a record written before word 4; never written as `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub origin: Option<ToolOrigin>,
    /// The operation the tool's own definition declares (record word 4, R7;
    /// edit, command, fetch and agent added by VIBE-3724's record word):
    /// written by the engine from the native tool, never guessed from a
    /// tool's name. Absent for every other tool, an MCP tool included; a
    /// client then keeps the tool's own name.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub operation: Option<ToolOperation>,
    /// What the call touched, from admission's resolution, never from the
    /// model's words (VIBE-3724's record word): absent when there is no
    /// fact; never written as `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub target: Option<ToolTarget>,
    /// What admitted the call: a person's answer to it, a policy rule, or a
    /// standing grant with its scope (VIBE-3724's record word): absent when
    /// there is no fact; never written as `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub admitted_by: Option<AdmittedBy>,
    /// Why the call was refused, when a protected floor refused it
    /// (VIBE-3724's record word): absent when there is no fact; never
    /// written as `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub refusal: Option<ToolRefusal>,
    /// What refused the call, when policy, a hook, the sandbox or a
    /// person's answer refused it (record word 6). Absent for a call that was
    /// not refused, and in a record written before word 6.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub refused_by: Option<ToolDecisionSource>,
    /// The provider resource this call resolved, from the provider's resolve
    /// answer at this call (record word 6, G24). Never taken from the model's
    /// arguments or words. Absent for a call that resolved no provider
    /// resource, and in a record written before word 6.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mention: Option<crate::mention::MentionRef>,
}

/// What a call touched (VIBE-3724): a resolved path, a network host, or
/// both; at least one is named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ToolTargetWire")]
pub struct ToolTarget {
    /// The resolved path, as admission resolved it.
    pub path: Option<Label>,
    /// The network host, its own fact.
    pub host: Option<Label>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolTargetWire {
    #[serde(deserialize_with = "crate::ident::nullable")]
    path: Option<Label>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    host: Option<Label>,
}

impl TryFrom<ToolTargetWire> for ToolTarget {
    type Error = &'static str;

    fn try_from(wire: ToolTargetWire) -> Result<ToolTarget, &'static str> {
        if wire.path.is_none() && wire.host.is_none() {
            return Err("a target names a path, a host or both");
        }
        Ok(ToolTarget {
            path: wire.path,
            host: wire.host,
        })
    }
}

/// What admitted a call (VIBE-3724), adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AdmittedBy {
    /// A person's answer to this call.
    Asked {},
    /// A policy rule.
    Rule {
        /// The rule.
        rule: Name,
    },
    /// A standing grant of this session, with its scope.
    Grant {
        /// The grant's scope.
        scope: GrantScope,
    },
    /// The session's standing /lfg (allow without asking), under the same
    /// floors (VIBE-3724; CAD-3873 FINAL). Its own source, never a grant the
    /// person did not make; the body is empty, and a member added later is a
    /// later record word (record word 10, [`super::word10`]).
    Lfg {},
}

wire_enum! {
    /// Why a protected floor refused a call (VIBE-3724). A later kind is a
    /// later word.
    pub enum ToolRefusalKind {
        /// A read under a read-protected floor entry.
        ProtectedRead = "protected_read",
    }
}

/// A floor's refusal of a call (VIBE-3724).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRefusal {
    /// The kind.
    pub kind: ToolRefusalKind,
    /// The floor entry's own pattern, such as `$HYPER_HOME/keys`.
    pub pattern: Content,
}

/// Where a tool comes from (record word 4, R6), adjacently tagged (`kind`,
/// `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ToolOrigin {
    /// A tool the build carries.
    BuiltIn {},
    /// A package's tool, at the generation the run pins.
    Package {
        /// The package.
        package: PackageId,
        /// The generation: the package revision digest, as a
        /// [`crate::package::RunPin`] names it.
        generation: Digest,
    },
}

wire_enum! {
    /// The operation a tool's own definition declares (record word 4, R7).
    pub enum ToolOperation {
        /// It reads a file.
        Read = "read",
        /// It searches files.
        Search = "search",
        /// It edits or writes files (edit, write, apply_patch).
        Edit = "edit",
        /// It runs or drives a process (the shell family).
        Command = "command",
        /// It fetches from the network (web_fetch).
        Fetch = "fetch",
        /// It starts, messages, waits for or interrupts an agent.
        Agent = "agent",
    }
}

/// What decided a tool call's refusal (record word 6): the bounded twin of
/// [`crate::ports::policy::DecisionSource`] on the conversation wire, with
/// the same kind words. It carries no policy layer because that layer is not
/// part of the rocket.app/1 document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ToolDecisionSource {
    /// A protected-floor entry.
    ProtectedFloor { pattern: Label },
    /// A rule.
    Rule {
        id: Id,
        effect: crate::ports::policy::RuleEffect,
    },
    /// A session grant from `allow_always`.
    Grant { request: Id },
    /// A session grant that matched but had expired.
    GrantExpired {
        request: Id,
        expires_at_unix_ms: u64,
    },
    /// The permission mode.
    Mode {
        mode: crate::ports::policy::PermissionMode,
    },
    /// The workspace's trust.
    Trust {
        trust: crate::ports::policy::WorkspaceTrust,
    },
    /// A hook.
    Hook {
        id: Id,
        class: crate::ports::hooks::HookClass,
    },
    /// The executor's sandbox refused.
    Sandbox {},
    /// The command parser could not account for the command.
    Opaque {},
    /// A person's answer to an approval.
    Approval {
        request: Id,
        #[serde(deserialize_with = "crate::ident::nullable")]
        answered_via: Option<Name>,
    },
    /// An approval expired. The fallback is deny.
    Expiry { request: Id },
}

impl TryFrom<&crate::ports::policy::DecisionSource> for ToolDecisionSource {
    type Error = crate::ident::BoundError;

    fn try_from(source: &crate::ports::policy::DecisionSource) -> Result<Self, Self::Error> {
        use crate::ports::policy::DecisionSource as S;
        Ok(match source {
            S::ProtectedFloor { pattern, layer: _ } => Self::ProtectedFloor {
                pattern: Label::new(pattern)?,
            },
            S::Rule {
                id,
                layer: _,
                effect,
            } => Self::Rule {
                id: Id::new(id)?,
                effect: *effect,
            },
            S::Grant { request } => Self::Grant {
                request: Id::new(request)?,
            },
            S::GrantExpired {
                request,
                expires_at_unix_ms,
            } => Self::GrantExpired {
                request: Id::new(request)?,
                expires_at_unix_ms: *expires_at_unix_ms,
            },
            S::Mode { mode } => Self::Mode { mode: *mode },
            S::Trust { trust } => Self::Trust { trust: *trust },
            S::Hook { id, class } => Self::Hook {
                id: Id::new(id)?,
                class: *class,
            },
            S::Sandbox => Self::Sandbox {},
            S::Opaque => Self::Opaque {},
            S::Approval {
                request,
                answered_via,
            } => Self::Approval {
                request: Id::new(request)?,
                answered_via: answered_via.as_deref().map(Name::new).transpose()?,
            },
            S::Expiry { request } => Self::Expiry {
                request: Id::new(request)?,
            },
        })
    }
}

/// The most bytes an explainer's markup may hold (VIBE-3726).
pub const EXPLAINER_MARKUP_MAX: usize = 16 * 1024;
/// The tallest an explainer may be drawn, in CSS pixels (VIBE-3726).
pub const EXPLAINER_HEIGHT_MAX: u32 = 1200;

/// An inline explainer (VIBE-3726; the coordinator's ruling A5, class C under
/// rocket-review's conditions). The model writes static markup and a text
/// fallback; a page draws the markup in a sandboxed frame that grants no
/// script, no same origin, no forms, no popups and no navigation, and every
/// other view draws the fallback only. The markup is never put into any
/// other view and is escaped wherever it is quoted. Decode refuses, as defence
/// in depth (the frame is the boundary), a script, an event attribute, a
/// form, an embedded frame or object, and any address that is not a fragment
/// or a `data:image/` value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ExplainerBodyWire")]
pub struct ExplainerBody {
    /// Its title.
    pub title: Label,
    /// The static markup, at most [`EXPLAINER_MARKUP_MAX`] bytes.
    pub markup: Content,
    /// The words every view without a frame draws; always present.
    pub text_fallback: Content,
    /// The tallest it may be drawn, 1 to [`EXPLAINER_HEIGHT_MAX`].
    pub height_max: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainerBodyWire {
    title: Label,
    markup: Content,
    text_fallback: Content,
    height_max: u32,
}

impl TryFrom<ExplainerBodyWire> for ExplainerBody {
    type Error = String;

    fn try_from(wire: ExplainerBodyWire) -> Result<ExplainerBody, String> {
        if wire.markup.as_str().len() > EXPLAINER_MARKUP_MAX {
            return Err(format!(
                "an explainer's markup is at most {EXPLAINER_MARKUP_MAX} bytes"
            ));
        }
        if wire.height_max == 0 || wire.height_max > EXPLAINER_HEIGHT_MAX {
            return Err(format!(
                "an explainer's height is 1 to {EXPLAINER_HEIGHT_MAX}"
            ));
        }
        if let Some(why) = explainer_markup_problem(wire.markup.as_str()) {
            return Err(format!("an explainer's markup is refused: {why}"));
        }
        Ok(ExplainerBody {
            title: wire.title,
            markup: wire.markup,
            text_fallback: wire.text_fallback,
            height_max: wire.height_max,
        })
    }
}

/// Why `markup` is not static markup an explainer may carry, or `None`
/// (VIBE-3726). Defence in depth beside the page's sandboxed frame.
pub fn explainer_markup_problem(markup: &str) -> Option<&'static str> {
    let lower = markup.to_ascii_lowercase();
    for (tag, why) in [
        ("<script", "a script element"),
        ("<iframe", "an embedded frame"),
        ("<frame", "an embedded frame"),
        ("<object", "an embedded object"),
        ("<embed", "an embedded object"),
        ("<form", "a form"),
        ("<input", "a form control"),
        ("<button", "a form control"),
        ("<link", "a linked resource"),
        ("<meta", "a meta element"),
        ("<base", "a base address"),
        ("<style", "a style element (inline style attributes only)"),
    ] {
        if lower.contains(tag) {
            return Some(why);
        }
    }
    if lower.contains("javascript:") || lower.contains("vbscript:") {
        return Some("a script address");
    }
    // An event attribute: `on<letters>` then `=` after optional spaces, where
    // `on` starts an attribute name (after a space, a quote or a slash).
    let bytes = lower.as_bytes();
    for i in 1..bytes.len().saturating_sub(2) {
        let before = bytes[i - 1];
        let starts_name = matches!(before, b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'"' | b'\'');
        if starts_name && bytes[i] == b'o' && bytes[i + 1] == b'n' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j > i + 2 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return Some("an event attribute");
                }
            }
        }
    }
    // Every address an attribute or a style names is a fragment or a data image.
    for key in [
        "src=",
        "href=",
        "action=",
        "formaction=",
        "poster=",
        "background=",
        "srcset=",
        "url(",
    ] {
        let mut from = 0;
        while let Some(at) = lower[from..].find(key) {
            let start = from + at + key.len();
            let value = lower[start..]
                .trim_start_matches(|c: char| c == '"' || c == '\'' || c.is_ascii_whitespace());
            if !(value.starts_with('#') || value.starts_with("data:image/")) {
                return Some("an address that is not a fragment or a data image");
            }
            from = start;
        }
    }
    None
}

/// A file change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileChangeBody {
    /// The changed path.
    pub path: Label,
    /// Lines added.
    pub added: u64,
    /// Lines removed.
    pub removed: u64,
    /// The diff, or its first chunk.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub diff: Option<Content>,
    /// Whether the diff is longer than this chunk and must be paged.
    pub truncated: bool,
}

/// An approval prompt, as an item. The prompt itself is the server request
/// `request` at `revision`. With the item's `thread`, `turn` and `id`, the
/// request's `operation_id`, `revision` and `generation` form the decision
/// identity Lanes shows for the same decision
/// ([`super::request::DecisionIdentity::of_item`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBody {
    /// The server request.
    pub request: RequestId,
    /// The operation the request decides (the request's `operation_id`).
    pub operation_id: OperationId,
    /// The request's revision.
    pub revision: Revision,
    /// The engine incarnation that opened the request.
    pub generation: Generation,
    /// What it asks about.
    pub kind: ApprovalKind,
    /// The one-line form.
    pub summary: Label,
    /// The resolved working directory.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cwd: Option<Label>,
    /// The worktree name, when the effect reports one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub worktree: Option<Label>,
    /// The resolved isolation mechanism; absent means unreported.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub sandbox: Option<crate::tools::effect::IsolationMechanism>,
    /// Why recovery withdrew this approval, when the engine generation ended.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub withdrawn: Option<WithdrawnCode>,
    /// The policy rule and its words, when reported.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub policy: Option<ApprovalPolicy>,
    /// The exact effect this answer binds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effect_digest: Option<Digest>,
    /// The complete session grant an Allow always answer writes.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub always: Option<GrantCeiling>,
    /// The risks it carries (PRD RKT-UX-6).
    pub risk_flags: BoundedVec<RiskFlag, LIST_MAX>,
    /// The committed answer, once there is one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub decision: Option<ApprovalDecision>,
    /// The all-built-in-tools grant an `allow_all_tools` answer writes,
    /// shown before the answer as [`ApprovalBody::always`] is (VIBE-3724's
    /// record word): absent when the card does not offer it; never written as
    /// `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub all_tools: Option<AllToolsCeiling>,
    /// Whether `summary` was cut to its bound (record word 6). A word-6
    /// writer writes it on every approval, true or false. Absent in a record
    /// written before word 6, and never `null`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub summary_cut: Option<bool>,
    /// Where the committed answer was given (record word 6). Absent while
    /// there is no answer, and in a record written before word 6.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub answered_via: Option<crate::conversation::index::AnsweredVia>,
}

wire_enum! {
    /// A reach an all-built-in-tools grant leaves out (VIBE-3724): the
    /// card says what it does not cover.
    pub enum LeftOutReach {
        /// A call that starts a process or runs code.
        StartsProcess = "starts_process",
        /// A call that starts an agent's run.
        StartsRun = "starts_run",
        /// A call whose effect outlives the session.
        OutlivesSession = "outlives_session",
        /// A call that reaches the network (a web fetch).
        ReachesNetwork = "reaches_network",
        /// A call whose reach is not known (a plugin or MCP tool).
        Opaque = "opaque",
    }
}

/// The ceiling of an `allow_all_tools` grant (VIBE-3724): what it leaves out
/// and when it ends. It leaves out every reach but `contained`, so decode
/// refuses a list that omits one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AllToolsCeilingWire")]
pub struct AllToolsCeiling {
    /// The reaches it leaves out: all five.
    pub except: BoundedVec<LeftOutReach, 5>,
    /// The absolute expiry in milliseconds since the Unix epoch.
    pub expires_at_unix_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllToolsCeilingWire {
    except: BoundedVec<LeftOutReach, 5>,
    expires_at_unix_ms: u64,
}

impl TryFrom<AllToolsCeilingWire> for AllToolsCeiling {
    type Error = &'static str;

    fn try_from(wire: AllToolsCeilingWire) -> Result<AllToolsCeiling, &'static str> {
        use crate::model::WireEnum;
        if LeftOutReach::ALL
            .iter()
            .any(|reach| !wire.except.iter().any(|left| left == reach))
        {
            return Err("an all-tools ceiling leaves out every reach but contained");
        }
        Ok(AllToolsCeiling {
            except: wire.except,
            expires_at_unix_ms: wire.expires_at_unix_ms,
        })
    }
}

/// A policy rule reported with an approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPolicy {
    /// The rule identifier.
    pub rule: Name,
    /// The rule's words.
    pub words: ShortText,
    /// The policy revision that supplied the rule.
    pub revision: Revision,
}

/// The exact session grant shown before an Allow always answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCeiling {
    /// The covered tool.
    pub tool: Name,
    /// The covered argument pattern; absent covers every call of the tool.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub specifier: Option<Content>,
    /// The absolute expiry in milliseconds since the Unix epoch.
    pub expires_at_unix_ms: u64,
}

/// A typed refusal of an inference control or reasoning part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceRefusalDetail {
    /// The refusal row.
    pub refusal: crate::ports::inference::InferenceRefusal,
    /// The control, when the refusal names one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub control: Option<crate::ports::inference::Control>,
    /// The part's index in the submitted request.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub part_index: Option<u32>,
}

/// The two effects of a refused dispatch after an approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectChange {
    /// The effect the person allowed.
    pub allowed: Digest,
    /// The effect the engine now resolves.
    pub current: Digest,
}

/// One error code's closed detail words (record word 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorDetails {
    /// The error item's code.
    pub code: &'static str,
    /// The detail words it admits.
    pub details: &'static [&'static str],
}

/// Every code that takes a detail, with its words.
pub const ERROR_DETAILS: &[ErrorDetails] = &[ErrorDetails {
    code: "budget_refused",
    details: &["daily_own", "daily_team", "commission"],
}];

/// An error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "ErrorBodyWire")]
pub struct ErrorBody {
    /// A snake_case reason: a value of the contract value `exec.exit_reasons`
    /// (for example `stream_interrupted`, `throttle_unreachable`,
    /// `pool_refused`), or `policy_refused`, `generation_stale`,
    /// `effect_unknown`, `effect_settled`, `effect_digest_mismatch`,
    /// `work_refused`, or `execution_holder_gone`
    /// ([`EXECUTION_HOLDER_GONE`](super::outcome::EXECUTION_HOLDER_GONE)).
    /// For `effect_settled` the item's status says what Work answered for a
    /// call that was parked when an interrupt ended its turn (`refused`:
    /// Work refused the operation, nothing ran; `completed`: the attempt ran
    /// to its end; `cancelled`: stopped by a cancel, whether it had started
    /// is not known; `failed`: Work's attempt failed, with Work's reason),
    /// and `unresolved` is null.
    pub code: Name,
    /// What happened, for a person.
    pub message: ShortText,
    /// For an effect whose result is unknown (`effect_unknown`), who can
    /// settle it, what stays retained until then, and the recovery the
    /// engine supports (HV-RB-02/03); `None` for every other error.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub unresolved: Option<UnresolvedState>,
    /// The refusal detail, without flattening its typed facts into prose.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub inference_refusal: Option<InferenceRefusalDetail>,
    /// The effects compared after a bound answer, when they differ.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effect_change: Option<EffectChange>,
    /// The provider's refusal, on the error that ends a declined turn
    /// (code [`MODEL_DECLINED`](super::outcome::MODEL_DECLINED); VIBE-3682
    /// repair item 2, record word 5): the closed category and the
    /// provider's explanation. The explanation is outside text: a reader
    /// draws it only after the engine's text cleaner, as text, in the turn's
    /// facts and in no row. Absent-only (a present `null` is refused), and
    /// present only on that code.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub declined: Option<crate::ports::inference::ProviderRefusal>,
    /// A closed word that refines `code`, from the code's row of
    /// [`ERROR_DETAILS`]. Absent when the code has no row or the writer knows
    /// no word, and in a record written before word 6.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub detail: Option<Name>,
}

impl ErrorBody {
    /// Whether `detail` is one of the words [`ERROR_DETAILS`] lists for
    /// `code`.
    pub fn detail_admitted(code: &str, detail: &str) -> bool {
        ERROR_DETAILS
            .iter()
            .find(|row| row.code == code)
            .is_some_and(|row| row.details.contains(&detail))
    }
}

/// The decoded members of an [`ErrorBody`] before the declined member's rule
/// is checked: the same members with the same decoding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBodyWire {
    /// A snake_case reason: a value of the contract value `exec.exit_reasons`
    /// (for example `stream_interrupted`, `throttle_unreachable`,
    /// `pool_refused`), or `policy_refused`, `generation_stale`,
    /// `effect_unknown`, `effect_settled`, `effect_digest_mismatch`,
    /// `work_refused`, or `execution_holder_gone`
    /// ([`EXECUTION_HOLDER_GONE`](super::outcome::EXECUTION_HOLDER_GONE)).
    /// For `effect_settled` the item's status says what Work answered for a
    /// call that was parked when an interrupt ended its turn (`refused`:
    /// Work refused the operation, nothing ran; `completed`: the attempt ran
    /// to its end; `cancelled`: stopped by a cancel, whether it had started
    /// is not known; `failed`: Work's attempt failed, with Work's reason),
    /// and `unresolved` is null.
    code: Name,
    /// What happened, for a person.
    message: ShortText,
    /// For an effect whose result is unknown (`effect_unknown`), who can
    /// settle it, what stays retained until then, and the recovery the
    /// engine supports (HV-RB-02/03); `None` for every other error.
    #[serde(deserialize_with = "crate::ident::nullable")]
    unresolved: Option<UnresolvedState>,
    /// The refusal detail, without flattening its typed facts into prose.
    #[serde(deserialize_with = "crate::ident::nullable")]
    inference_refusal: Option<InferenceRefusalDetail>,
    /// The effects compared after a bound answer, when they differ.
    #[serde(deserialize_with = "crate::ident::nullable")]
    effect_change: Option<EffectChange>,
    /// The provider's refusal, on the error that ends a declined turn
    /// (code [`MODEL_DECLINED`](super::outcome::MODEL_DECLINED); VIBE-3682
    /// repair item 2, record word 5): the closed category and the
    /// provider's explanation. The explanation is outside text: a reader
    /// draws it only after the engine's text cleaner, as text, in the turn's
    /// facts and in no row. Absent-only (a present `null` is refused), and
    /// present only on that code.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    declined: Option<crate::ports::inference::ProviderRefusal>,
    #[serde(default, deserialize_with = "crate::ident::present")]
    detail: Option<Name>,
}

/// The sentence of an error that carries `declined` under another code.
pub const DECLINED_OUTSIDE_ITS_END: &str = "declined is present only on the model_declined error";

impl TryFrom<ErrorBodyWire> for ErrorBody {
    type Error = String;

    fn try_from(wire: ErrorBodyWire) -> Result<Self, Self::Error> {
        if wire.declined.is_some() && wire.code.as_str() != super::outcome::MODEL_DECLINED {
            return Err(DECLINED_OUTSIDE_ITS_END.to_owned());
        }
        if let Some(detail) = &wire.detail
            && !ErrorBody::detail_admitted(wire.code.as_str(), detail.as_str())
        {
            return Err(format!(
                "error item: detail {} is not a word of code {}",
                detail.as_str(),
                wire.code.as_str()
            ));
        }
        Ok(Self {
            code: wire.code,
            message: wire.message,
            unresolved: wire.unresolved,
            inference_refusal: wire.inference_refusal,
            effect_change: wire.effect_change,
            declined: wire.declined,
            detail: wire.detail,
        })
    }
}

wire_enum! {
    /// The recovery the engine supports after a turn or an effect did not
    /// settle cleanly. A client offers exactly this action, by its word,
    /// and never invents another.
    pub enum RecoveryAction {
        /// Ask the effect's owner by the original operation id before
        /// anything else; a resubmit follows only the owner's answer, never
        /// a guess (architecture lock L13).
        Reconcile = "reconcile",
        /// Reattach to the retained live session and continue.
        Attach = "attach",
        /// Resume the thread from its journal in a new turn.
        Resume = "resume",
        /// Fork the thread at its last committed boundary.
        Fork = "fork",
        /// No supported recovery: a person decides.
        Stop = "stop",
    }
}

/// One obligation retained while an effect's result is unknown: the
/// logical operation that may or may not have run, and what it was. It
/// stays until its owner settles it; it is never dropped or retried blind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedObligation {
    /// The original logical operation, the key any lookup uses.
    pub operation_id: OperationId,
    /// The work attempt, when the effect ran as work (decision A21).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub attempt: Option<Id>,
    /// The effect's one-line form, for a person.
    pub summary: Label,
}

/// An unresolved effect as a person sees it (HV-RB-02/03): the owner that
/// can settle it, the obligations retained until it does, and the one
/// recovery action the engine supports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnresolvedState {
    /// The owner that can settle the effect by lookup, as a word: `work`
    /// for an attempt Work holds, `capability` for a capability owner's
    /// invocation.
    pub owner: Name,
    /// What stays retained until the owner settles it.
    pub obligations: BoundedVec<RetainedObligation, LIST_MAX>,
    /// The recovery the engine supports.
    pub recovery: RecoveryAction,
}

/// Observed usage of one item (PRD section 5B.6, RKT-CE-7). Unknown counts
/// are `None`, never zero.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemUsage {
    /// The tokens of the call that produced the item.
    pub tokens: TokenUsage,
    /// Throttle's `request_id` join key.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_id: Option<Id>,
    /// Throttle's `turn_key` join key.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub turn_key: Option<Id>,
}

wire_enum! {
    /// The expandable body kinds an item can carry (PRD section 5B.22 rule
    /// 2, spelled snake_case). Four may be held by reference
    /// ([`BodyKind::is_by_reference`]).
    pub enum BodyKind {
        /// Markdown text.
        Markdown = "markdown",
        /// A diff, read in pages.
        DiffRef = "diff_ref",
        /// Terminal output, read in pages. Its chunks are text in the lanes2
        /// `text` alphabet, which refuses control characters, so raw escape
        /// sequences never cross; how terminal styling crosses is open with
        /// the lanes2 subset owner.
        AnsiRef = "ansi_ref",
        /// A table.
        Table = "table",
        /// A reasoning digest.
        ReasoningDigest = "reasoning_digest",
        /// An approval prompt.
        ApprovalPrompt = "approval_prompt",
        /// An agent card.
        AgentCard = "agent_card",
        /// A plan card.
        PlanCard = "plan_card",
        /// A workflow stage.
        WorkflowStage = "workflow_stage",
    }
}

impl BodyKind {
    /// Whether content of this kind may live in the engine and be read in
    /// pages through a [`ContentRef`]: markdown, diffs, ANSI output and
    /// tables. The other kinds are always inline.
    pub fn is_by_reference(self) -> bool {
        matches!(
            self,
            BodyKind::Markdown | BodyKind::DiffRef | BodyKind::AnsiRef | BodyKind::Table
        )
    }
}

wire_enum! {
    /// Which content of an item `item/page` reads (PRD section 5B.22 rule
    /// 4). `content` is the primary content: message text, reasoning text,
    /// tool output or a file change's diff. The others name a
    /// [`ContentRef`] member of the item's body.
    pub enum PagePart {
        /// The primary content.
        Content = "content",
        /// A terminal block's ANSI output.
        Ansi = "ansi",
        /// The rest of a structured table.
        Structured = "structured",
        /// A summary.
        Summary = "summary",
        /// A context edit's replacement.
        Replacement = "replacement",
        /// A rationale.
        Rationale = "rationale",
    }
}

/// Why a [`ContentRef`] or a [`TableBody`] is refused. Decoding reports it
/// as `DecodeError::Invalid` at the value's pointer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BodyError {
    /// The body kind is never held by reference.
    #[error("content of kind `{0}` is never held by reference")]
    NotByReference(BodyKind),
    /// The inline chunk is longer than the content.
    #[error("the inline chunk of {inline} bytes is longer than the content's {bytes} bytes")]
    InlineLonger {
        /// The inline chunk's length.
        inline: u64,
        /// The content's length.
        bytes: u64,
    },
    /// `truncated` disagrees with the inline chunk and the content's length.
    #[error("truncated is {truncated}, but the inline chunk holds {inline} of {bytes} bytes")]
    TruncatedMismatch {
        /// The flag as given.
        truncated: bool,
        /// The inline chunk's length.
        inline: u64,
        /// The content's length.
        bytes: u64,
    },
    /// A table has no column.
    #[error("a table needs at least one column")]
    NoColumns,
    /// A row's width differs from the column count.
    #[error("table row {row} has {cells} cells, the table has {columns} columns")]
    RowWidth {
        /// The row, from 0.
        row: usize,
        /// Its cell count.
        cells: usize,
        /// The column count.
        columns: usize,
    },
    /// `truncated` disagrees with `rest`.
    #[error("a table is truncated exactly when it has a rest")]
    RestMismatch,
    /// The rest of a table is not a `table` reference.
    #[error("the rest of a table is a `table` reference, not `{0}`")]
    RestKind(BodyKind),
}

/// Content that lives in the engine and is read in pages (PRD section 5B.22
/// rule 4). `inline` is its first chunk, `None` when nothing has been
/// produced yet, and `truncated` says that more than the chunk exists. Only
/// the four by-reference kinds are accepted; a `table` reference pages
/// tab-separated rows in the table's column order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ContentRefWire")]
pub struct ContentRef {
    /// Its body kind: markdown, diff_ref, ansi_ref or table.
    pub kind: BodyKind,
    /// What to pass to `item/page` for this content.
    pub part: PagePart,
    /// Its total size now, in bytes; it grows while streaming.
    pub bytes: u64,
    /// The SHA-256 of the whole content once it is complete.
    pub digest: Option<Digest>,
    /// Its first chunk, at most [`crate::ident::CONTENT_MAX_BYTES`].
    pub inline: Option<Content>,
    /// Whether more than `inline` exists.
    pub truncated: bool,
}

impl ContentRef {
    /// Content of `kind` and `bytes` bytes with its first chunk `inline`;
    /// `truncated` is derived. Refuses a kind that is never by reference and
    /// a chunk longer than the content.
    pub fn new(
        kind: BodyKind,
        part: PagePart,
        bytes: u64,
        digest: Option<Digest>,
        inline: Option<Content>,
    ) -> Result<ContentRef, BodyError> {
        let held = inline_len(inline.as_ref());
        ContentRef::checked(ContentRef {
            kind,
            part,
            bytes,
            digest,
            inline,
            truncated: held < bytes,
        })
    }

    fn checked(content: ContentRef) -> Result<ContentRef, BodyError> {
        if !content.kind.is_by_reference() {
            return Err(BodyError::NotByReference(content.kind));
        }
        let inline = inline_len(content.inline.as_ref());
        if inline > content.bytes {
            return Err(BodyError::InlineLonger {
                inline,
                bytes: content.bytes,
            });
        }
        if content.truncated != (inline < content.bytes) {
            return Err(BodyError::TruncatedMismatch {
                truncated: content.truncated,
                inline,
                bytes: content.bytes,
            });
        }
        Ok(content)
    }
}

fn inline_len(inline: Option<&Content>) -> u64 {
    inline.map_or(0, |text| {
        u64::try_from(text.as_str().len()).unwrap_or(u64::MAX)
    })
}

/// The wire form of a [`ContentRef`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentRefWire {
    kind: BodyKind,
    part: PagePart,
    bytes: u64,
    #[serde(deserialize_with = "crate::ident::nullable")]
    digest: Option<Digest>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    inline: Option<Content>,
    truncated: bool,
}

impl TryFrom<ContentRefWire> for ContentRef {
    type Error = BodyError;

    fn try_from(wire: ContentRefWire) -> Result<ContentRef, BodyError> {
        ContentRef::checked(ContentRef {
            kind: wire.kind,
            part: wire.part,
            bytes: wire.bytes,
            digest: wire.digest,
            inline: wire.inline,
            truncated: wire.truncated,
        })
    }
}

/// One row of a [`TableBody`].
pub type TableRow = BoundedVec<Label, TABLE_COLUMNS_MAX>;

/// A small table, inline and bounded (Rocket! interface spec, part A,
/// A-D5). Every row has exactly one cell per column. A larger table keeps
/// its first rows here and pages the rest as a `table` [`ContentRef`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TableBodyWire")]
pub struct TableBody {
    /// The column headers, at most [`TABLE_COLUMNS_MAX`].
    pub columns: BoundedVec<Label, TABLE_COLUMNS_MAX>,
    /// The rows, at most [`LIST_MAX`].
    pub rows: BoundedVec<TableRow, LIST_MAX>,
    /// Whether more rows exist than these.
    pub truncated: bool,
    /// The remaining rows, by reference; `Some` exactly when truncated.
    pub rest: Option<ContentRef>,
}

impl TableBody {
    /// A table, checked: at least one column, every row as wide as the
    /// columns, and a `table` rest exactly when truncated.
    pub fn new(
        columns: BoundedVec<Label, TABLE_COLUMNS_MAX>,
        rows: BoundedVec<TableRow, LIST_MAX>,
        rest: Option<ContentRef>,
    ) -> Result<TableBody, BodyError> {
        TableBody::checked(TableBody {
            columns,
            rows,
            truncated: rest.is_some(),
            rest,
        })
    }

    fn checked(table: TableBody) -> Result<TableBody, BodyError> {
        if table.columns.is_empty() {
            return Err(BodyError::NoColumns);
        }
        for (row, cells) in table.rows.iter().enumerate() {
            if cells.len() != table.columns.len() {
                return Err(BodyError::RowWidth {
                    row,
                    cells: cells.len(),
                    columns: table.columns.len(),
                });
            }
        }
        if table.truncated != table.rest.is_some() {
            return Err(BodyError::RestMismatch);
        }
        if let Some(rest) = &table.rest
            && rest.kind != BodyKind::Table
        {
            return Err(BodyError::RestKind(rest.kind));
        }
        Ok(table)
    }
}

/// The wire form of a [`TableBody`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TableBodyWire {
    columns: BoundedVec<Label, TABLE_COLUMNS_MAX>,
    rows: BoundedVec<TableRow, LIST_MAX>,
    truncated: bool,
    #[serde(deserialize_with = "crate::ident::nullable")]
    rest: Option<ContentRef>,
}

impl TryFrom<TableBodyWire> for TableBody {
    type Error = BodyError;

    fn try_from(wire: TableBodyWire) -> Result<TableBody, BodyError> {
        TableBody::checked(TableBody {
            columns: wire.columns,
            rows: wire.rows,
            truncated: wire.truncated,
            rest: wire.rest,
        })
    }
}

/// An inline terminal block (PRD RKT-TL-6; section 5B.22 rule 9): a command
/// on the thread's persistent `$SHELL` session. Its bytes never cross inline
/// beyond the first chunk; they are an `ansi_ref` read in pages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtyBlockBody {
    /// The command line.
    pub command: Label,
    /// Where it runs.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cwd: Option<Label>,
    /// The thread's persistent shell session.
    pub shell_session: Id,
    /// `running` while the command runs; `completed`, `stopped`,
    /// `abandoned` or `unknown` after (contract value
    /// `background.owner_state`, PRD RKT-RT-14).
    pub owner_state: BackgroundOwnerState,
    /// The exit code, once it exited.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub exit_code: Option<i64>,
    /// How long it ran, in milliseconds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub duration_ms: Option<u64>,
    /// The terminal's columns at start; `None` before the PTY opened.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cols: Option<u32>,
    /// The terminal's rows at start; `None` before the PTY opened.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub rows: Option<u32>,
    /// Whether it was sent to the background with a monitor.
    pub background: bool,
    /// The monitor's id, when it runs in the background.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub monitor: Option<Id>,
    /// Its output with ANSI styling: an `ansi_ref` read as part `ansi`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub ansi: Option<ContentRef>,
    /// The effective value of the setting `shell.output_to_context`
    /// (`none`, `summary` or `full`), read at run time.
    pub to_context: Name,
}

wire_enum! {
    /// Why a checkpoint was taken (PRD RKT-RT-7, section 5B.6
    /// "Snapshots"). Proposed words, owner Rocket!.
    pub enum CheckpointReason {
        /// At the start of a turn.
        TurnStart = "turn_start",
        /// At the end of a turn.
        TurnEnd = "turn_end",
        /// On request.
        Manual = "manual",
        /// Before a rewind.
        Rewind = "rewind",
    }
}

/// A rewind point: a per-turn snapshot of the workspace tree (PRD section
/// 5B.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointBody {
    /// Why it was taken.
    pub reason: CheckpointReason,
    /// The tree digest in Rocket!'s own object store; `None` when no
    /// snapshot was taken.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub snapshot: Option<Digest>,
    /// The item that was the head of the branch at the checkpoint.
    pub head: ItemId,
}

// Keep one authority type while the node-side hook port stays feature-free.
pub use crate::ports::hooks::CompactionReason;

/// A compaction: a branch whose head supersedes a span of the active path
/// (PRD RKT-RT-7, RKT-CM-3). The span stays in history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionBody {
    /// Why it ran.
    pub reason: CompactionReason,
    /// The first item of the superseded span.
    pub supersedes_from: ItemId,
    /// The last item of the superseded span, inclusive.
    pub supersedes_to: ItemId,
    /// The summary: a `markdown` reference read as part `summary`.
    pub summary: ContentRef,
    /// The reasoning-ledger items kept beside the summary (PRD section
    /// 5B.19).
    pub ledger: BoundedVec<ItemId, LIST_MAX>,
    /// The span's size before, in tokens; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tokens_before: Option<u64>,
    /// The summary's size after, in tokens; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tokens_after: Option<u64>,
    /// The model Throttle reports served the compaction call.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub served_model: Option<ModelRef>,
}

wire_enum! {
    /// What a context edit does (PRD RKT-CM-10). Every edit is appended; the
    /// original item stays in the log.
    pub enum ContextEditOp {
        /// Leave the item out of model context.
        Omit = "omit",
        /// Put a replacement in its place.
        Replace = "replace",
        /// Keep it in context through compaction.
        Pin = "pin",
        /// Undo an earlier edit.
        Restore = "restore",
    }
}

wire_enum! {
    /// Who proposed a context edit (PRD RKT-CM-10).
    pub enum ContextEditor {
        /// The person driving the thread.
        You = "you",
        /// The agent; applied only on approval.
        Agent = "agent",
    }
}

/// An edit of model context (PRD RKT-CM-10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEditBody {
    /// The item edited.
    pub target: ItemId,
    /// What the edit does.
    pub op: ContextEditOp,
    /// Who proposed it.
    pub proposed_by: ContextEditor,
    /// The approval an agent's proposal waits on.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub approval: Option<RequestId>,
    /// For `replace` only, the replacement: a `markdown` reference read as
    /// part `replacement`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub replacement: Option<ContentRef>,
    /// What the edit costs in prompt-cache tokens, from the manifest and the
    /// last cache decision receipt; `None` when Throttle reported nothing.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cache_cost_tokens: Option<u64>,
    /// The context tokens it saves; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub saving_tokens: Option<u64>,
}

/// A label on an item (PRD RKT-CM-11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelBody {
    /// The item labelled.
    pub target: ItemId,
    /// The label.
    pub label: Label,
}

/// The summary of a branch that was left (PRD RKT-CM-11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchSummaryBody {
    /// The head of the branch left.
    pub left_head: ItemId,
    /// The head of the branch entered.
    pub entered_head: ItemId,
    /// The summary: a `markdown` reference read as part `summary`.
    pub summary: ContentRef,
    /// The files the left branch read.
    pub files_read: BoundedVec<Label, LIST_MAX>,
    /// The files the left branch changed.
    pub files_changed: BoundedVec<Label, LIST_MAX>,
}

wire_enum! {
    /// Why opaque reasoning was left out of a call (PRD section 5B.19,
    /// RKT-CM-6).
    pub enum OmissionReason {
        /// Throttle's reasoning scope changed.
        ReasoningScopeChanged = "reasoning_scope_changed",
        /// The model changed.
        ModelChanged = "model_changed",
        /// The engine changed.
        EngineChanged = "engine_changed",
        /// The setting `reasoning.carry_over` lowered what is carried.
        CarryOver = "carry_over",
        /// Throttle no longer holds the referenced reasoning block.
        ReasoningBlockUnavailable = "reasoning_block_unavailable",
    }
}

/// Opaque reasoning left out of a call, and why (PRD section 5B.19,
/// RKT-CM-6). The omitted items stay in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmissionBody {
    /// The reasoning items left out.
    pub omitted: BoundedVec<ItemId, LIST_MAX>,
    /// Why.
    pub reason: OmissionReason,
    /// The model before the change.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub from_model: Option<ModelRef>,
    /// The model after the change.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub to_model: Option<ModelRef>,
    /// The effective value of the setting `reasoning.carry_over` (`none`,
    /// `summary` or `full`), read at run time.
    pub lowered_to: Name,
}

wire_enum! {
    /// The state of an artifact: the contract value `artifact.state` (PRD
    /// RKT-CE-6).
    pub enum ArtifactState {
        /// Saved and unchanged.
        Committed = "committed",
        /// Not saved; the exit status survives.
        Unsaved = "unsaved",
        /// Gone.
        Missing = "missing",
        /// Changed since it was saved.
        Altered = "altered",
    }
}

/// A durable handle to a spill or an artifact (PRD RKT-CE-6, "Durable
/// handles").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBody {
    /// The handle.
    pub handle: Id,
    /// Its state.
    pub state: ArtifactState,
    /// Where it is saved.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub path: Option<Label>,
    /// Its content class, such as `text` or `image`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub mime_class: Option<Name>,
    /// Its size, in bytes.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub bytes: Option<u64>,
    /// Its SHA-256.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub digest: Option<Digest>,
    /// The tool item whose output it holds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub source: Option<ItemId>,
    /// The exit code of that tool, kept on `unsaved` so the exit status
    /// survives.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub exit_code: Option<i64>,
    /// Its content, read as part `content`: a `markdown`, `ansi_ref` or
    /// `table` reference; `None` when it is missing.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub content: Option<ContentRef>,
    /// Display text the turn produced for it (record word 6, G25).
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub title: Option<Label>,
    /// The provider resource it shows, from the provider's resolve answer
    /// at the call (record word 6, G25).
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mention: Option<crate::mention::MentionRef>,
}
