//! Items: the units of a thread's log (PRD section 5B.6; section 5B.22
//! rule 2, the presentation model).
//!
//! A thread holds turns and a turn holds items. Items form a tree: each
//! records its parent. Every item records its engine, its requested and
//! served model reference and its timing (PRD RKT-RT-7). The item kinds of
//! this cut are message, reasoning, tool, file change, approval and error;
//! the PTY block, agent, workflow stage, plan, checkpoint, context edit and
//! label kinds are not defined yet.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, RequestId, ThreadId, TurnId};
use crate::ident::{BoundedVec, Content, Id, LIST_MAX, Label, Name, Revision, ShortText};
use crate::model::{Engine, ModelRef, ReasoningForm, RiskFlag, wire_enum};

/// An action id a client may offer for an item (PRD section 5B.22 rule 2:
/// "the action ids it offers"). Action ids are strings, not behaviour.
pub type ActionId = Name;

/// Expand an item's body. Offered on every item.
pub const ACTION_ITEM_EXPAND: &str = "item.expand";
/// Copy an item's text. Offered on every item.
pub const ACTION_ITEM_COPY: &str = "item.copy";
/// Answer the server request an approval item shows. Offered on approvals.
pub const ACTION_APPROVAL_ANSWER: &str = "approval.answer";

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
        /// Refused by policy or by the user (PRD RKT-SF-1).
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
    /// What an approval asks about.
    pub enum ApprovalKind {
        /// Running a command.
        Command = "command",
        /// Changing a file.
        FileChange = "file_change",
        /// Granting a tool permission.
        Permissions = "permissions",
    }
}

wire_enum! {
    /// An answer to an approval (design system `vocabulary.md`: "Allow once ·
    /// Allow always · Deny · Edit"; Esc is Cancel, PRD section 5B.12).
    pub enum ApprovalDecision {
        /// Allow this once.
        AllowOnce = "allow_once",
        /// Allow this and the same request from now on.
        AllowAlways = "allow_always",
        /// Refuse.
        Deny = "deny",
        /// Edit the request before it runs.
        Edit = "edit",
        /// Dismiss without deciding.
        Cancel = "cancel",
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
}

/// An item's kind and body, adjacently tagged (`kind`, `body`).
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
        }
    }
}

/// A message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageBody {
    /// Who wrote it.
    pub role: MessageRole,
    /// Its text, or its first chunk; `None` while the first delta is pending.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub text: Option<Content>,
    /// Whether the text is longer than this chunk and must be paged.
    pub truncated: bool,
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
/// `request` at `revision`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBody {
    /// The server request.
    pub request: RequestId,
    /// The request's revision.
    pub revision: Revision,
    /// What it asks about.
    pub kind: ApprovalKind,
    /// The one-line form.
    pub summary: Label,
    /// The risks it carries (PRD RKT-UX-6).
    pub risk_flags: BoundedVec<RiskFlag, LIST_MAX>,
    /// The committed answer, once there is one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub decision: Option<ApprovalDecision>,
}

/// An error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    /// A snake_case reason: a value of the contract value `exec.exit_reasons`
    /// (for example `stream_interrupted`, `throttle_unreachable`,
    /// `pool_refused`), or `policy_refused`, `generation_stale`,
    /// `effect_unknown` or `work_refused`.
    pub code: Name,
    /// What happened, for a person.
    pub message: ShortText,
}
