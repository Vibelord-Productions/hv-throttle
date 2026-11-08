//! Items: the units of a thread's log (PRD section 5B.6; section 5B.22
//! rule 2, the presentation model).
//!
//! A thread holds turns and a turn holds items. Items form a tree: each
//! records its parent. Every item records its engine, its requested and
//! served model reference, the request class of the call that produced it,
//! its observed token usage and its timing (PRD RKT-RT-7, section 5B.6). The
//! item kinds here are message, reasoning, tool, file change, approval and
//! error.
//!
//! Large content lives in the engine and is read in pages (section 5B.22
//! rule 4). [`BodyKind`] names the expandable body kinds of rule 2,
//! [`ContentRef`] is content held by reference, [`TableBody`] is a small
//! inline table, and [`PagePart`] names which content of an item `item/page`
//! reads.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, RequestId, ThreadId, TurnId};
use super::request::{DecisionKind, OptionRole};
use super::telemetry::TokenUsage;
use crate::ident::{
    BoundedVec, Content, Digest, Generation, Id, LIST_MAX, Label, Name, OperationId, Revision,
    ShortText, TABLE_COLUMNS_MAX,
};
use crate::model::{Engine, ModelRef, ReasoningForm, RequestClass, RiskFlag, wire_enum};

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
    /// What an approval item asks about. The approval item is the item form
    /// of every server request (PRD section 5B.12, "Server requests"),
    /// including `input/request` and `mcp/elicitation`.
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
        /// Allow this once. The single-key answer (`a` in Rocket!, `A` in
        /// the Lanes directory) binds to this option by its id.
        AllowOnce = "allow_once",
        /// Allow this and the same request from now on. It needs an
        /// explicit selection: never a single key and never the fallback.
        AllowAlways = "allow_always",
        /// Refuse.
        Deny = "deny",
        /// Edit the request before it runs, where an editor exists.
        Edit = "edit",
    }
}

impl ApprovalDecision {
    /// The option's role on the decision: `allow_once` and `allow_always`
    /// approve, `deny` rejects, `edit` is custom.
    pub fn role(self) -> OptionRole {
        match self {
            ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => OptionRole::Approve,
            ApprovalDecision::Deny => OptionRole::Reject,
            ApprovalDecision::Edit => OptionRole::Custom,
        }
    }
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
        /// Terminal output with its ANSI styling, read in pages.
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
