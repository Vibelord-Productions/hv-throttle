//! Server requests and their answers (PRD section 5B.12, "Server requests and
//! approval identity"; Rocket! plan section 5; harness model HC-3 item 7).
//!
//! Approvals, input, elicitation and results are server-to-client
//! requests. Each carries a request id and a revision. The first committed answer wins;
//! every other attached client receives a withdrawal. This module carries
//! those values; the engine applies the rules: an answer for an older
//! revision is superseded, an answer naming an older generation is stale,
//! and the first committed answer closes the request.
//!
//! One approval is one decision, shared with Lanes (hypervibe PR #50; the
//! final decision field list agreed with Lanes on 8 November). Its identity,
//! [`DecisionIdentity`], is the request's operation, revision, turn,
//! generation (the Lanes incarnation), item and thread; the request id
//! seeds the host's prompt id unchanged. The first committed answer wins by
//! compare-and-set on the operation and the revision. Rocket! is the
//! producer: [`DecisionFields`] carries the optional fields of that
//! decision, and [`ServerRequest::options`] derives its options and their
//! roles. Cancel (Esc) is a local dismiss: never an option and never a
//! withdrawal. A result ([`super::result`]) offers `accept` and `reject`,
//! and no fallback accepts it.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, RequestId, ThreadId, TurnId};
use super::item::{ApprovalBody, ApprovalDecision, Item};
use super::result::{ResultCard, ResultError, ResultRequest};
pub use crate::conversation::index::{DecisionKind, OptionRole};
use crate::ident::{
    BoundedVec, Generation, LIST_MAX, Label, Name, OperationId, PROMPT_OPTIONS_MAX, Revision,
    ShortText,
};
use crate::model::{RiskFlag, WireEnum, wire_enum};

/// A server request: an approval, an input request, an MCP elicitation or a
/// result. Decoding checks its decision fields against its options
/// ([`ServerRequest::check`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ServerRequestWire")]
pub struct ServerRequest {
    /// The request. It seeds the host's prompt id unchanged.
    pub request: RequestId,
    /// The operation the request decides. With `revision` it is the
    /// compare-and-set key of the first committed answer.
    pub operation_id: OperationId,
    /// Its revision. One counter, engine-owned; the host echoes it.
    pub revision: Revision,
    /// The thread it belongs to.
    pub thread: ThreadId,
    /// The turn it belongs to.
    pub turn: TurnId,
    /// The item that shows it: an approval item, or a result item for a
    /// result. Every server request has one.
    pub item: ItemId,
    /// The engine generation that opened it (the Lanes incarnation).
    pub generation: Generation,
    /// When it opened, milliseconds since the Unix epoch.
    pub opened_at_unix_ms: u64,
    /// The optional fields of the decision Lanes shows for it.
    pub decision: DecisionFields,
    /// What it asks.
    pub payload: ServerRequestPayload,
    /// The answers an approval offers, in the order the card draws them
    /// (VIBE-3724's record word): written by the engine, and the ONLY answers
    /// it accepts for this request. Absent means the four of
    /// [`ApprovalDecision::V1_OFFER`]. Decode refuses a set without
    /// `allow_once` and `deny`, one with a duplicate, a present `null`, and a
    /// set on a payload that is not an approval.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub offered: Option<BoundedVec<ApprovalDecision, OFFERED_MAX>>,
}

/// The most answers an approval offers (VIBE-3724).
pub const OFFERED_MAX: usize = 6;

impl ServerRequest {
    /// The decision's options, in order. An approval offers the four
    /// [`ApprovalDecision`]s, each with its role; an input request offers
    /// its choices, whose ids are their indices from 0 (the
    /// `AnswerBody::Input` choice) and which have no role; an elicitation
    /// offers none; a result offers `accept` and `reject`
    /// ([`ResultRequest::options`]).
    pub fn options(&self) -> Vec<DecisionOption> {
        match &self.payload {
            ServerRequestPayload::ApprovalCommand(_)
            | ServerRequestPayload::ApprovalFileChange(_)
            | ServerRequestPayload::ApprovalPermissions(_) => self
                .offered
                .as_ref()
                .map_or(&ApprovalDecision::V1_OFFER[..], |offered| {
                    offered.as_slice()
                })
                .iter()
                .map(|decision| DecisionOption {
                    id: option_id(decision.wire()),
                    role: Some(decision.role()),
                })
                .collect(),
            ServerRequestPayload::InputRequest(input) => (0..input.options.len())
                .map(|index| DecisionOption {
                    id: option_id(&index.to_string()),
                    role: None,
                })
                .collect(),
            ServerRequestPayload::McpElicitation(_) => Vec::new(),
            ServerRequestPayload::Result(_) => ResultRequest::options(),
            ServerRequestPayload::Commission(_) => super::commission::CommissionDecision::options(),
        }
    }

    /// Check the decision fields against the options: `recommended` and
    /// `fallback` name options, a fallback never approves (registry
    /// `approval.expiry_s`: waiting never authorizes an effect), and an
    /// expiry and a fallback come together. The coupling is Lanes': its
    /// agreed decision field list (8 November) says "the host applies
    /// `fallback` at `expires_at_unix_ms`, closes with cause `expired`", so
    /// an expiry with no fallback gives the host nothing to apply, and a
    /// fallback with no expiry is never applied. A result's card is checked
    /// too ([`ResultRequest::check`]), and so is its option set, so waiting
    /// never accepts a result.
    pub fn check(&self) -> Result<(), DecisionError> {
        let fields = &self.decision;
        if fields.expires_at_unix_ms.is_some() != fields.fallback.is_some() {
            return Err(DecisionError::ExpiryWithoutFallback);
        }
        let options = self.options();
        if let ServerRequestPayload::Result(result) = &self.payload {
            result.check()?;
            ResultRequest::check_options(&options)?;
        }
        let find = |member: &'static str, id: &Name| {
            options
                .iter()
                .find(|option| option.id == *id)
                .ok_or_else(|| DecisionError::UnknownOption {
                    member,
                    option: id.as_str().to_owned(),
                })
        };
        if let Some(recommended) = &fields.recommended {
            find("recommended", recommended)?;
        }
        if let Some(fallback) = &fields.fallback {
            let option = find("fallback", fallback)?;
            if option.role == Some(OptionRole::Approve) {
                return Err(DecisionError::FallbackApproves(
                    fallback.as_str().to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// The option id spelled `text`, which the caller knows is valid.
pub(super) fn option_id(text: &str) -> Name {
    match Name::new(text) {
        Ok(id) => id,
        Err(error) => unreachable!("{text:?} is a valid option id: {error}"),
    }
}

/// The wire form of a [`ServerRequest`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerRequestWire {
    request: RequestId,
    operation_id: OperationId,
    revision: Revision,
    thread: ThreadId,
    turn: TurnId,
    item: ItemId,
    generation: Generation,
    opened_at_unix_ms: u64,
    decision: DecisionFields,
    payload: ServerRequestPayload,
    #[serde(default, deserialize_with = "crate::ident::present")]
    offered: Option<BoundedVec<ApprovalDecision, OFFERED_MAX>>,
}

impl TryFrom<ServerRequestWire> for ServerRequest {
    type Error = DecisionError;

    fn try_from(wire: ServerRequestWire) -> Result<ServerRequest, DecisionError> {
        let request = ServerRequest {
            request: wire.request,
            operation_id: wire.operation_id,
            revision: wire.revision,
            thread: wire.thread,
            turn: wire.turn,
            item: wire.item,
            generation: wire.generation,
            opened_at_unix_ms: wire.opened_at_unix_ms,
            decision: wire.decision,
            payload: wire.payload,
            offered: wire.offered,
        };
        if let Some(offered) = &request.offered {
            let approval = matches!(
                request.payload,
                ServerRequestPayload::ApprovalCommand(_)
                    | ServerRequestPayload::ApprovalFileChange(_)
                    | ServerRequestPayload::ApprovalPermissions(_)
            );
            if !approval {
                return Err(DecisionError::OfferedSet(
                    "only an approval names its offered answers",
                ));
            }
            let has = |d: ApprovalDecision| offered.iter().any(|o| *o == d);
            if !has(ApprovalDecision::AllowOnce) || !has(ApprovalDecision::Deny) {
                return Err(DecisionError::OfferedSet(
                    "an offered set holds allow_once and deny",
                ));
            }
            if offered
                .iter()
                .enumerate()
                .any(|(i, d)| offered.iter().skip(i + 1).any(|e| e == d))
            {
                return Err(DecisionError::OfferedSet(
                    "an offered set names each answer once",
                ));
            }
        }
        request.check()?;
        Ok(request)
    }
}

/// One option of a decision, as [`ServerRequest::options`] derives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionOption {
    /// The option's id: an [`ApprovalDecision`] or
    /// [`super::result::ResultDecision`] spelling, or an input choice's
    /// index from 0.
    pub id: Name,
    /// Its role, for an approval or a result option.
    pub role: Option<OptionRole>,
}

/// The optional fields of a decision (final decision field list, 8
/// November). Every member may be empty; [`DecisionFields::default`] has
/// none. Rocket! sends one question per decision and never a multi-select,
/// so those two fields of the list are derived, not carried.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionFields {
    /// The option the agent recommends, by id. A client never preselects
    /// it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub recommended: Option<Name>,
    /// What the effect does, in one line: the payload kind, its risk flags
    /// and the tool's effect class.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effect: Option<Label>,
    /// What waits on the decision, in one line: the turn, or a workflow
    /// stage.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub blocks: Option<Label>,
    /// Whether the effect can be undone; `None` when unknown, and a client
    /// then says nothing.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub undoable: Option<bool>,
    /// When the host applies `fallback` and closes the decision as expired,
    /// milliseconds since the Unix epoch. Rocket! has no timer of its own:
    /// it sets this only from the setting `approval.expiry_s`, whose
    /// default `none` keeps the request pending.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub expires_at_unix_ms: Option<u64>,
    /// The option the host applies at expiry, by id. It never approves.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub fallback: Option<Name>,
}

/// Why a decision's fields or a withdrawal are refused. Decoding reports it
/// as `DecodeError::Invalid` at the value's pointer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecisionError {
    /// An expiry without a fallback, or a fallback without an expiry
    /// ([`ServerRequest::check`] cites the Lanes rule).
    #[error("a decision has an expiry exactly when it has a fallback")]
    ExpiryWithoutFallback,
    /// `recommended` or `fallback` names no option of the request.
    #[error("decision member `{member}` names no option `{option}`")]
    UnknownOption {
        /// The member.
        member: &'static str,
        /// The option id it names.
        option: String,
    },
    /// The fallback approves; waiting never authorizes an effect and never
    /// accepts a result.
    #[error("the fallback `{0}` approves, and waiting never authorizes an effect")]
    FallbackApproves(String),
    /// An approval's offered set is out of its bounds (VIBE-3724).
    #[error("{0}")]
    OfferedSet(&'static str),
    /// An option set names `cancel`, which is a local dismiss and never an
    /// option.
    #[error("cancel is a local dismiss, never an option")]
    CancelOption,
    /// A result's option set is not exactly `accept` (approve), then
    /// `reject` (reject).
    #[error("a result offers exactly `accept` (approve), then `reject` (reject)")]
    ResultOptions,
    /// A result's card is refused.
    #[error(transparent)]
    Result(#[from] ResultError),
    /// A withdrawal names a replacing operation exactly when it was
    /// superseded, and never its own operation.
    #[error("a withdrawal names a replacing operation exactly when it is superseded")]
    SupersededBy,
}

/// The identity of one decision, the same on Rocket!'s approval or result
/// item and server request and on the Lanes decision: the request, the decided
/// operation, the revision, the turn, the engine generation (the Lanes
/// incarnation), the item and the thread. It is derived from what the
/// request, item and withdrawal carry, never a second id.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionIdentity {
    /// The request; it seeds the host's prompt id unchanged.
    pub request: RequestId,
    /// The operation decided.
    pub operation_id: OperationId,
    /// The request's revision.
    pub revision: Revision,
    /// The turn it blocks.
    pub turn: TurnId,
    /// The engine generation that opened it (the Lanes incarnation).
    pub generation: Generation,
    /// The item that shows it: an approval item, or a result item.
    pub item: ItemId,
    /// The thread.
    pub thread: ThreadId,
}

impl DecisionIdentity {
    /// The identity of `request`.
    pub fn of_request(request: &ServerRequest) -> DecisionIdentity {
        DecisionIdentity {
            request: request.request.clone(),
            operation_id: request.operation_id.clone(),
            revision: request.revision,
            turn: request.turn.clone(),
            generation: request.generation,
            item: request.item.clone(),
            thread: request.thread.clone(),
        }
    }

    /// The identity shown by the result item `item` with body `card`.
    pub fn of_result_item(item: &Item, card: &ResultCard) -> DecisionIdentity {
        DecisionIdentity {
            request: card.request.clone(),
            operation_id: card.operation_id.clone(),
            revision: card.revision,
            turn: item.turn.clone(),
            generation: card.generation,
            item: item.id.clone(),
            thread: item.thread.clone(),
        }
    }

    /// The identity shown by the approval item `item` with body `body`.
    pub fn of_item(item: &Item, body: &ApprovalBody) -> DecisionIdentity {
        DecisionIdentity {
            request: body.request.clone(),
            operation_id: body.operation_id.clone(),
            revision: body.revision,
            turn: item.turn.clone(),
            generation: body.generation,
            item: item.id.clone(),
            thread: item.thread.clone(),
        }
    }

    /// The identity a withdrawal closes.
    pub fn of_withdrawal(withdrawal: &Withdrawal) -> DecisionIdentity {
        DecisionIdentity {
            request: withdrawal.request.clone(),
            operation_id: withdrawal.operation_id.clone(),
            revision: withdrawal.revision,
            turn: withdrawal.turn.clone(),
            generation: withdrawal.generation,
            item: withdrawal.item.clone(),
            thread: withdrawal.thread.clone(),
        }
    }

    /// Whether `answer` is bound to this decision: the same request,
    /// revision and generation. An answer that is not is refused
    /// (`superseded` or `stale_generation`) and nothing commits.
    pub fn matches(&self, answer: &Answer) -> bool {
        answer.request == self.request
            && answer.revision == self.revision
            && answer.expected_generation == self.generation
    }

    /// The compare-and-set key of the first committed answer: the operation
    /// and the revision.
    pub fn commit_key(&self) -> (&OperationId, Revision) {
        (&self.operation_id, self.revision)
    }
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
    /// Accept or reject a Work result. Boxed: the card is several times
    /// the size of the other payloads, and every server request and `rocket
    /// exec` line would carry its size inline.
    #[serde(rename = "work/result")]
    Result(Box<ResultRequest>),
    /// Commit or revise a commission draft (S15). Boxed like the result.
    #[serde(rename = "work/commission")]
    Commission(Box<super::commission::CommissionTerms>),
}

impl ServerRequestPayload {
    /// The kind of the decision Lanes shows for it: approvals are
    /// `permission`, an input request is `question`, an elicitation is
    /// `input`, a result is `result`.
    pub fn decision_kind(&self) -> DecisionKind {
        match self {
            ServerRequestPayload::ApprovalCommand(_)
            | ServerRequestPayload::ApprovalFileChange(_)
            | ServerRequestPayload::ApprovalPermissions(_) => DecisionKind::Permission,
            ServerRequestPayload::InputRequest(_) => DecisionKind::Question,
            ServerRequestPayload::McpElicitation(_) => DecisionKind::Input,
            ServerRequestPayload::Result(_) => DecisionKind::Result,
            ServerRequestPayload::Commission(_) => DecisionKind::Commission,
        }
    }

    /// The wire spelling of the payload's kind (also its method name).
    pub fn kind(&self) -> &'static str {
        match self {
            ServerRequestPayload::ApprovalCommand(_) => "approval/command",
            ServerRequestPayload::ApprovalFileChange(_) => "approval/fileChange",
            ServerRequestPayload::ApprovalPermissions(_) => "approval/permissions",
            ServerRequestPayload::InputRequest(_) => "input/request",
            ServerRequestPayload::McpElicitation(_) => "mcp/elicitation",
            ServerRequestPayload::Result(_) => "work/result",
            ServerRequestPayload::Commission(_) => "work/commission",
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
    /// The path, or the first of several.
    pub path: Label,
    /// Every path the change touches, in order, starting with `path`; one
    /// entry for a single-file change (SPEC-TOOLS section 6.1).
    pub paths: BoundedVec<Label, LIST_MAX>,
    /// Lines added.
    pub added: u64,
    /// Lines removed.
    pub removed: u64,
    /// Whether the request's item carries a diff preview a person can read
    /// before answering (the file change's `diff`, paged with `item/page`).
    /// `false` means the person decides on the paths and counts alone.
    pub preview: bool,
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

/// An answer to a server request. It is bound to the decision whose
/// request, revision and generation it names
/// ([`DecisionIdentity::matches`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The request answered.
    pub request: RequestId,
    /// The revision answered.
    pub revision: Revision,
    /// The answering call's own operation id, kept across retries: a retry
    /// returns the same [`AnswerResult`].
    pub operation_id: OperationId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The answer.
    pub body: AnswerBody,
    /// The surface the answer came from, when the sender knows it. The
    /// engine journals it with the answer, so "answered elsewhere" renders
    /// on every other surface (PRD RKT-LN-12; the Lanes `PromptClosed`
    /// twin carries the same word). It is a fact for people, never an
    /// authority: the host asserts the principal.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub answered_via: Option<AnswerSurface>,
}

wire_enum! {
    /// Where an answer was given: the words of Lanes' `answered_via`, so
    /// the decision's Lanes twin names the same surface (PRD RKT-LN-12).
    pub enum AnswerSurface {
        /// At the desk: a terminal or desktop client.
        Desk = "desk",
        /// On the phone.
        Phone = "phone",
        /// In the conversation itself.
        Conversation = "conversation",
        /// From the lane directory.
        Directory = "directory",
    }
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
    /// A result answer: accept, or reject with its reason (C-10).
    Result(super::result::ResultAnswer),
    /// Commit or revise a commission card (S15).
    Commission(super::commission::CommissionAnswer),
    /// C-23's `edit ‹words›` on an approval: deny the pending effect and
    /// steer the agent with the instruction, as one answer. The option the
    /// person picked is [`super::item::ApprovalDecision::Edit`]; the words
    /// ride here.
    Edit { instruction: ShortText },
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
    /// The operation the request decides, so the answering client holds the
    /// whole decision identity.
    pub operation_id: OperationId,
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
    /// Why a server request closed. Rocket! withdraws a request as
    /// `cancelled`, or as `superseded` when a newer request replaces it; a
    /// generation change closes it as `generation_ended`; `answered` closes
    /// it for every client but the one whose answer committed. Expiry is the
    /// host's: Rocket! has no timer of its own (PRD RKT-RT-2).
    pub enum WithdrawalReason {
        /// Another client's answer was committed first.
        Answered = "answered",
        /// The turn was interrupted.
        Cancelled = "cancelled",
        /// A newer request replaced it.
        Superseded = "superseded",
        /// The engine generation that opened it ended.
        GenerationEnded = "generation_ended",
    }
}

wire_enum! {
    /// Why an approval item was withdrawn by the engine.
    pub enum WithdrawnCode {
        /// A newer revision replaced the request.
        StaleRevision = "stale_revision",
        /// The request was already closed.
        Withdrawn = "withdrawn",
        /// The engine generation that opened the request ended.
        GenerationEnded = "generation_ended",
    }
}

/// A withdrawal: the request closed without this client's answer. It names
/// the whole decision identity, so a close from one generation can never
/// close a decision of another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WithdrawalWire")]
pub struct Withdrawal {
    /// The request.
    pub request: RequestId,
    /// Its revision.
    pub revision: Revision,
    /// Why it closed.
    pub reason: WithdrawalReason,
    /// The operation the request decided.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The turn.
    pub turn: TurnId,
    /// The item that shows the request.
    pub item: ItemId,
    /// The engine generation that opened the request.
    pub generation: Generation,
    /// The replacing request's operation; `Some` exactly when superseded.
    pub superseded_by: Option<OperationId>,
}

impl Withdrawal {
    /// The withdrawal of `decision` for `reason`. A `superseded` withdrawal
    /// needs the replacing operation: use [`Withdrawal::superseded`].
    pub fn new(
        decision: &DecisionIdentity,
        reason: WithdrawalReason,
    ) -> Result<Withdrawal, DecisionError> {
        Withdrawal::build(decision, reason, None)
    }

    /// The withdrawal of `decision` because the request of operation `by`
    /// replaced it.
    pub fn superseded(
        decision: &DecisionIdentity,
        by: OperationId,
    ) -> Result<Withdrawal, DecisionError> {
        Withdrawal::build(decision, WithdrawalReason::Superseded, Some(by))
    }

    fn build(
        decision: &DecisionIdentity,
        reason: WithdrawalReason,
        superseded_by: Option<OperationId>,
    ) -> Result<Withdrawal, DecisionError> {
        Withdrawal::checked(Withdrawal {
            request: decision.request.clone(),
            revision: decision.revision,
            reason,
            operation_id: decision.operation_id.clone(),
            thread: decision.thread.clone(),
            turn: decision.turn.clone(),
            item: decision.item.clone(),
            generation: decision.generation,
            superseded_by,
        })
    }

    fn checked(withdrawal: Withdrawal) -> Result<Withdrawal, DecisionError> {
        let superseded = withdrawal.reason == WithdrawalReason::Superseded;
        let consistent = match &withdrawal.superseded_by {
            Some(by) => superseded && *by != withdrawal.operation_id,
            None => !superseded,
        };
        if consistent {
            Ok(withdrawal)
        } else {
            Err(DecisionError::SupersededBy)
        }
    }
}

/// The wire form of a [`Withdrawal`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalWire {
    request: RequestId,
    revision: Revision,
    reason: WithdrawalReason,
    operation_id: OperationId,
    thread: ThreadId,
    turn: TurnId,
    item: ItemId,
    generation: Generation,
    #[serde(deserialize_with = "crate::ident::nullable")]
    superseded_by: Option<OperationId>,
}

impl TryFrom<WithdrawalWire> for Withdrawal {
    type Error = DecisionError;

    fn try_from(wire: WithdrawalWire) -> Result<Withdrawal, DecisionError> {
        Withdrawal::checked(Withdrawal {
            request: wire.request,
            revision: wire.revision,
            reason: wire.reason,
            operation_id: wire.operation_id,
            thread: wire.thread,
            turn: wire.turn,
            item: wire.item,
            generation: wire.generation,
            superseded_by: wire.superseded_by,
        })
    }
}
