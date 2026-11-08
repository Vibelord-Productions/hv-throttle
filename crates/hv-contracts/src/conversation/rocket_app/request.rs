//! Server requests and their answers (PRD section 5B.12, "Server requests and
//! approval identity"; Rocket! plan section 5; harness model HC-3 item 7).
//!
//! Approvals, input and elicitation are server-to-client requests. Each
//! carries a request id and a revision. The first committed answer wins;
//! every other attached client receives a withdrawal; Esc is Cancel. This
//! module carries those values; the engine applies the rules: an answer for
//! an older revision is superseded, an answer naming an older generation is
//! stale, and the first committed answer closes the request.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, RequestId, ThreadId, TurnId};
use super::item::ApprovalDecision;
use crate::ident::{
    BoundedVec, Generation, LIST_MAX, Label, Name, OperationId, PROMPT_OPTIONS_MAX, Revision,
    ShortText,
};
use crate::model::{RiskFlag, wire_enum};

/// A server request: an approval, an input request or an MCP elicitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRequest {
    /// The request.
    pub request: RequestId,
    /// Its revision.
    pub revision: Revision,
    /// The thread it belongs to.
    pub thread: ThreadId,
    /// The turn it belongs to.
    pub turn: TurnId,
    /// The item that shows it, if any.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub item: Option<ItemId>,
    /// The engine generation that opened it.
    pub generation: Generation,
    /// When it opened, milliseconds since the Unix epoch.
    pub opened_at_unix_ms: u64,
    /// What it asks.
    pub payload: ServerRequestPayload,
}

/// What a server request asks, adjacently tagged (`kind`, `body`). The kind
/// is spelled as the request's method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub enum ServerRequestPayload {
    /// Approve a command.
    #[serde(rename = "approval/command")]
    ApprovalCommand(ApprovalCommand),
    /// Approve a file change.
    #[serde(rename = "approval/fileChange")]
    ApprovalFileChange(ApprovalFileChange),
    /// Grant a tool permission.
    #[serde(rename = "approval/permissions")]
    ApprovalPermissions(ApprovalPermissions),
    /// Answer a question.
    #[serde(rename = "input/request")]
    InputRequest(InputRequest),
    /// Fill in an MCP server's form.
    #[serde(rename = "mcp/elicitation")]
    McpElicitation(McpElicitation),
}

impl ServerRequestPayload {
    /// The wire spelling of the payload's kind (also its method name).
    pub fn kind(&self) -> &'static str {
        match self {
            ServerRequestPayload::ApprovalCommand(_) => "approval/command",
            ServerRequestPayload::ApprovalFileChange(_) => "approval/fileChange",
            ServerRequestPayload::ApprovalPermissions(_) => "approval/permissions",
            ServerRequestPayload::InputRequest(_) => "input/request",
            ServerRequestPayload::McpElicitation(_) => "mcp/elicitation",
        }
    }
}

/// Approve a command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCommand {
    /// The command's one-line form.
    pub command: Label,
    /// Where it would run.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cwd: Option<Label>,
    /// Its risks (PRD RKT-UX-6).
    pub risk_flags: BoundedVec<RiskFlag, LIST_MAX>,
    /// The tool that would run it.
    pub tool: Name,
}

/// Approve a file change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalFileChange {
    /// The path.
    pub path: Label,
    /// Lines added.
    pub added: u64,
    /// Lines removed.
    pub removed: u64,
    /// Its risks (PRD RKT-UX-6).
    pub risk_flags: BoundedVec<RiskFlag, LIST_MAX>,
}

/// Grant a tool permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPermissions {
    /// The tool.
    pub tool: Name,
    /// The rule specifier the grant would cover, if any.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub specifier: Option<Label>,
    /// Why the engine asks.
    pub reason: ShortText,
}

/// Answer a question.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputRequest {
    /// The question.
    pub question: ShortText,
    /// The offered choices.
    pub options: BoundedVec<Label, PROMPT_OPTIONS_MAX>,
    /// Whether free text is accepted besides the choices.
    pub free_text: bool,
}

/// Fill in an MCP server's form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpElicitation {
    /// The MCP server.
    pub server: Name,
    /// Its message.
    pub message: ShortText,
    /// The form's fields.
    pub fields: BoundedVec<ElicitationField, LIST_MAX>,
}

/// One field of an elicitation form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElicitationField {
    /// The field's key.
    pub name: Name,
    /// Its label.
    pub label: Label,
    /// Whether an answer must fill it.
    pub required: bool,
    /// Whether its value is a secret a client must not echo.
    pub secret: bool,
}

/// An answer to a server request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The request answered.
    pub request: RequestId,
    /// The revision answered.
    pub revision: Revision,
    /// The answer's operation id, kept across retries.
    pub operation_id: OperationId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The answer.
    pub body: AnswerBody,
}

/// The content of an answer, adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AnswerBody {
    /// An approval decision.
    Approval(ApprovalDecision),
    /// An input answer: a choice, free text, or both.
    Input {
        /// The index of the chosen option.
        #[serde(deserialize_with = "crate::ident::nullable")]
        choice: Option<u32>,
        /// Free text.
        #[serde(deserialize_with = "crate::ident::nullable")]
        text: Option<ShortText>,
    },
    /// Elicitation values.
    Elicitation {
        /// One value per answered field.
        values: BoundedVec<ElicitationValue, LIST_MAX>,
    },
    /// Dismissed (Esc). The body is an empty object.
    Cancel {},
}

/// One answered elicitation field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElicitationValue {
    /// The field's key.
    pub name: Name,
    /// The value.
    pub value: ShortText,
}

/// The engine's answer to an [`Answer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerResult {
    /// The request answered.
    pub request: RequestId,
    /// The revision answered.
    pub revision: Revision,
    /// What happened to the answer.
    pub outcome: AnswerOutcome,
}

/// What happened to an answer, adjacently tagged (`kind`, `body`). Variants
/// without data carry an empty object as their body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AnswerOutcome {
    /// The first committed answer: it closed the request.
    Committed {},
    /// The request has a newer revision; the answer did nothing.
    Superseded {
        /// The request's current revision.
        revision: Revision,
    },
    /// The request was already closed; the answer did nothing.
    Withdrawn {},
    /// The answer named an older engine generation; it did nothing.
    StaleGeneration {},
}

wire_enum! {
    /// Why a server request closed for the clients that did not answer it.
    pub enum WithdrawalReason {
        /// Another client's answer was committed first.
        Answered = "answered",
        /// The turn was interrupted.
        Cancelled = "cancelled",
        /// The engine generation that opened it ended.
        GenerationEnded = "generation_ended",
        /// It expired.
        Expired = "expired",
    }
}

/// A withdrawal: the request closed without this client's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawal {
    /// The request.
    pub request: RequestId,
    /// Its revision.
    pub revision: Revision,
    /// Why it closed.
    pub reason: WithdrawalReason,
}
