//! Methods, their parameters and results, and the event stream (PRD section
//! 5B.12; Rocket! plan section 5, "Protocol `rocket.app/1`").
//!
//! [`Params`] and [`ResultBody`] are adjacently tagged by `method` and
//! `body`, so a parameter object can never be read as another method's. The
//! ten client methods, the five server requests and the `event`
//! notification are the [`MethodName`]s of this cut. The plan's other
//! methods (`thread/fork`, `thread/list`, `review/start`, `agent/*`,
//! `workflow/*`, `model/*` and the rest) are not defined yet.

use serde::{Deserialize, Serialize};

use super::ids::{Cursor, ItemId, ThreadId, TurnId};
use super::item::Item;
use super::request::{Answer, AnswerResult, ServerRequest, Withdrawal};
use super::thread::{Thread, Turn};
use crate::ident::{
    BoundedVec, CONTENT_MAX_BYTES, Content, Generation, LIST_MAX, Label, Limit, Name, OperationId,
    PAGE_MAX_ITEMS, Revision,
};
use crate::model::{ModelRef, wire_enum};

/// The `limit` of `thread/read`: 1 to [`PAGE_MAX_ITEMS`] items.
pub type PageLimit = Limit<PAGE_MAX_ITEMS>;
/// The `limit` of `item/page`: 1 to [`CONTENT_MAX_BYTES`] bytes (the
/// `build_log` page precedent, harness model HC-3 item 4).
pub type ByteLimit = Limit<CONTENT_MAX_BYTES>;

wire_enum! {
    /// A method of `rocket.app/1`.
    pub enum MethodName {
        /// Negotiate the version and capabilities (client).
        Initialize = "initialize",
        /// Start a thread (client).
        ThreadStart = "thread/start",
        /// Resume a thread (client).
        ThreadResume = "thread/resume",
        /// Read a page of a thread's items (client).
        ThreadRead = "thread/read",
        /// Read a page of one item's content (client).
        ItemPage = "item/page",
        /// Start a turn (client).
        TurnStart = "turn/start",
        /// Steer the running turn (client).
        TurnSteer = "turn/steer",
        /// Interrupt the running turn (client).
        TurnInterrupt = "turn/interrupt",
        /// Answer a server request (client).
        RequestAnswer = "request/answer",
        /// Subscribe to a thread's events, replaying from a cursor (client).
        EventsSubscribe = "events/subscribe",
        /// Ask to approve a command (server request).
        ApprovalCommand = "approval/command",
        /// Ask to approve a file change (server request).
        ApprovalFileChange = "approval/fileChange",
        /// Ask to grant a tool permission (server request).
        ApprovalPermissions = "approval/permissions",
        /// Ask a question (server request).
        InputRequest = "input/request",
        /// Relay an MCP server's form (server request).
        McpElicitation = "mcp/elicitation",
        /// An event of the item stream (notification).
        Event = "event",
    }
}

impl MethodName {
    /// Whether a client sends this method to the engine.
    pub fn is_client_method(self) -> bool {
        matches!(
            self,
            MethodName::Initialize
                | MethodName::ThreadStart
                | MethodName::ThreadResume
                | MethodName::ThreadRead
                | MethodName::ItemPage
                | MethodName::TurnStart
                | MethodName::TurnSteer
                | MethodName::TurnInterrupt
                | MethodName::RequestAnswer
                | MethodName::EventsSubscribe
        )
    }

    /// Whether the engine sends this method to a client as a request.
    pub fn is_server_request(self) -> bool {
        matches!(
            self,
            MethodName::ApprovalCommand
                | MethodName::ApprovalFileChange
                | MethodName::ApprovalPermissions
                | MethodName::InputRequest
                | MethodName::McpElicitation
        )
    }
}

/// A request's parameters, adjacently tagged (`method`, `body`). The five
/// server-request variants each require a payload of their own kind; the
/// codec refuses any other (`DecodeError::MethodMismatch`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
pub enum Params {
    /// `initialize`.
    #[serde(rename = "initialize")]
    Initialize(InitializeParams),
    /// `thread/start`.
    #[serde(rename = "thread/start")]
    ThreadStart(ThreadStartParams),
    /// `thread/resume`.
    #[serde(rename = "thread/resume")]
    ThreadResume(ThreadResumeParams),
    /// `thread/read`.
    #[serde(rename = "thread/read")]
    ThreadRead(ThreadReadParams),
    /// `item/page`.
    #[serde(rename = "item/page")]
    ItemPage(ItemPageParams),
    /// `turn/start`.
    #[serde(rename = "turn/start")]
    TurnStart(TurnStartParams),
    /// `turn/steer`.
    #[serde(rename = "turn/steer")]
    TurnSteer(TurnSteerParams),
    /// `turn/interrupt`.
    #[serde(rename = "turn/interrupt")]
    TurnInterrupt(TurnInterruptParams),
    /// `request/answer`.
    #[serde(rename = "request/answer")]
    RequestAnswer(Answer),
    /// `events/subscribe`.
    #[serde(rename = "events/subscribe")]
    EventsSubscribe(SubscribeParams),
    /// `approval/command`, sent by the engine.
    #[serde(rename = "approval/command")]
    ApprovalCommand(ServerRequest),
    /// `approval/fileChange`, sent by the engine.
    #[serde(rename = "approval/fileChange")]
    ApprovalFileChange(ServerRequest),
    /// `approval/permissions`, sent by the engine.
    #[serde(rename = "approval/permissions")]
    ApprovalPermissions(ServerRequest),
    /// `input/request`, sent by the engine.
    #[serde(rename = "input/request")]
    InputRequest(ServerRequest),
    /// `mcp/elicitation`, sent by the engine.
    #[serde(rename = "mcp/elicitation")]
    McpElicitation(ServerRequest),
}

impl Params {
    /// The method these parameters belong to.
    pub fn method(&self) -> MethodName {
        match self {
            Params::Initialize(_) => MethodName::Initialize,
            Params::ThreadStart(_) => MethodName::ThreadStart,
            Params::ThreadResume(_) => MethodName::ThreadResume,
            Params::ThreadRead(_) => MethodName::ThreadRead,
            Params::ItemPage(_) => MethodName::ItemPage,
            Params::TurnStart(_) => MethodName::TurnStart,
            Params::TurnSteer(_) => MethodName::TurnSteer,
            Params::TurnInterrupt(_) => MethodName::TurnInterrupt,
            Params::RequestAnswer(_) => MethodName::RequestAnswer,
            Params::EventsSubscribe(_) => MethodName::EventsSubscribe,
            Params::ApprovalCommand(_) => MethodName::ApprovalCommand,
            Params::ApprovalFileChange(_) => MethodName::ApprovalFileChange,
            Params::ApprovalPermissions(_) => MethodName::ApprovalPermissions,
            Params::InputRequest(_) => MethodName::InputRequest,
            Params::McpElicitation(_) => MethodName::McpElicitation,
        }
    }

    /// The server request these parameters carry, for the five
    /// server-request methods.
    pub fn server_request(&self) -> Option<&ServerRequest> {
        match self {
            Params::ApprovalCommand(request)
            | Params::ApprovalFileChange(request)
            | Params::ApprovalPermissions(request)
            | Params::InputRequest(request)
            | Params::McpElicitation(request) => Some(request),
            _ => None,
        }
    }

    /// Server-request parameters for `request`, under the method its payload
    /// names.
    pub fn for_server_request(request: ServerRequest) -> Params {
        use super::request::ServerRequestPayload as Payload;
        let variant: fn(ServerRequest) -> Params = match &request.payload {
            Payload::ApprovalCommand(_) => Params::ApprovalCommand,
            Payload::ApprovalFileChange(_) => Params::ApprovalFileChange,
            Payload::ApprovalPermissions(_) => Params::ApprovalPermissions,
            Payload::InputRequest(_) => Params::InputRequest,
            Payload::McpElicitation(_) => Params::McpElicitation,
        };
        variant(request)
    }
}

/// A response's result, adjacently tagged (`method`, `body`) by the method
/// it answers. A client answers a server request with that request's method
/// and an [`Answer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
pub enum ResultBody {
    /// `initialize`.
    #[serde(rename = "initialize")]
    Initialize(InitializeResult),
    /// `thread/start`.
    #[serde(rename = "thread/start")]
    ThreadStart(ThreadResult),
    /// `thread/resume`.
    #[serde(rename = "thread/resume")]
    ThreadResume(ThreadResult),
    /// `thread/read`.
    #[serde(rename = "thread/read")]
    ThreadRead(ThreadReadResult),
    /// `item/page`.
    #[serde(rename = "item/page")]
    ItemPage(ItemPageResult),
    /// `turn/start`.
    #[serde(rename = "turn/start")]
    TurnStart(TurnResult),
    /// `turn/steer`.
    #[serde(rename = "turn/steer")]
    TurnSteer(TurnResult),
    /// `turn/interrupt`.
    #[serde(rename = "turn/interrupt")]
    TurnInterrupt(TurnResult),
    /// `request/answer`.
    #[serde(rename = "request/answer")]
    RequestAnswer(AnswerResult),
    /// `events/subscribe`.
    #[serde(rename = "events/subscribe")]
    EventsSubscribe(SubscribeResult),
    /// A client's answer to `approval/command`.
    #[serde(rename = "approval/command")]
    ApprovalCommand(Answer),
    /// A client's answer to `approval/fileChange`.
    #[serde(rename = "approval/fileChange")]
    ApprovalFileChange(Answer),
    /// A client's answer to `approval/permissions`.
    #[serde(rename = "approval/permissions")]
    ApprovalPermissions(Answer),
    /// A client's answer to `input/request`.
    #[serde(rename = "input/request")]
    InputRequest(Answer),
    /// A client's answer to `mcp/elicitation`.
    #[serde(rename = "mcp/elicitation")]
    McpElicitation(Answer),
}

impl ResultBody {
    /// The method this result answers.
    pub fn method(&self) -> MethodName {
        match self {
            ResultBody::Initialize(_) => MethodName::Initialize,
            ResultBody::ThreadStart(_) => MethodName::ThreadStart,
            ResultBody::ThreadResume(_) => MethodName::ThreadResume,
            ResultBody::ThreadRead(_) => MethodName::ThreadRead,
            ResultBody::ItemPage(_) => MethodName::ItemPage,
            ResultBody::TurnStart(_) => MethodName::TurnStart,
            ResultBody::TurnSteer(_) => MethodName::TurnSteer,
            ResultBody::TurnInterrupt(_) => MethodName::TurnInterrupt,
            ResultBody::RequestAnswer(_) => MethodName::RequestAnswer,
            ResultBody::EventsSubscribe(_) => MethodName::EventsSubscribe,
            ResultBody::ApprovalCommand(_) => MethodName::ApprovalCommand,
            ResultBody::ApprovalFileChange(_) => MethodName::ApprovalFileChange,
            ResultBody::ApprovalPermissions(_) => MethodName::ApprovalPermissions,
            ResultBody::InputRequest(_) => MethodName::InputRequest,
            ResultBody::McpElicitation(_) => MethodName::McpElicitation,
        }
    }
}

/// `initialize` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeParams {
    /// The protocol the client speaks: `rocket.app`.
    pub protocol: Name,
    /// The major version it speaks.
    pub version: u32,
    /// The client's name.
    pub client: Name,
    /// The capabilities it asks for.
    pub capabilities: BoundedVec<Name, LIST_MAX>,
}

/// `initialize` result. On the bridge the version negotiated at conversation
/// `open` is the one authority, and this answer agrees with it (PRD section
/// 5B.12, "Versioning").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeResult {
    /// The protocol the engine speaks.
    pub protocol: Name,
    /// The negotiated major version.
    pub version: u32,
    /// The engine's generation.
    pub engine_generation: Generation,
    /// The capabilities granted.
    pub capabilities: BoundedVec<Name, LIST_MAX>,
    /// The negotiated body bound, echoed (harness model HC-3 item 4).
    pub max_body_bytes: u64,
    /// Whether the engine serves `item/page`.
    pub pages: bool,
}

/// `thread/start` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadStartParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// A title.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// The thread's model.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// The thread's effort.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
}

/// The result of `thread/start` and `thread/resume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadResult {
    /// The thread.
    pub thread: Thread,
}

/// `thread/resume` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadResumeParams {
    /// The thread.
    pub thread: ThreadId,
    /// Where the client's durable view ends, if it has one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cursor: Option<Cursor>,
}

/// `thread/read` parameters: a page of items.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadReadParams {
    /// The thread.
    pub thread: ThreadId,
    /// The first item of the page; `None` for the thread's first item.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub from: Option<ItemId>,
    /// How many items, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
}

/// `thread/read` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadReadResult {
    /// The thread.
    pub thread: Thread,
    /// The page.
    pub items: BoundedVec<Item, PAGE_MAX_ITEMS>,
    /// The first item of the next page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<ItemId>,
}

/// `item/page` parameters: a byte range of one item's content (harness model
/// HC-3 item 4; the `build_log` precedent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPageParams {
    /// The item.
    pub item: ItemId,
    /// The first byte.
    pub offset: u64,
    /// How many bytes, 1 to [`CONTENT_MAX_BYTES`].
    pub limit: ByteLimit,
}

/// `item/page` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPageResult {
    /// The item.
    pub item: ItemId,
    /// The first byte of `text`.
    pub offset: u64,
    /// The page.
    pub text: Content,
    /// The offset of the next page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next_offset: Option<u64>,
}

/// `turn/start` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnStartParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The prompt.
    pub text: Content,
    /// A model for this turn.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// An effort for this turn.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
}

/// The result of `turn/start`, `turn/steer` and `turn/interrupt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnResult {
    /// The turn.
    pub turn: Turn,
}

/// `turn/steer` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnSteerParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The running turn.
    pub turn: TurnId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The steer.
    pub text: Content,
}

/// `turn/interrupt` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnInterruptParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The running turn.
    pub turn: TurnId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
}

/// `events/subscribe` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeParams {
    /// The thread.
    pub thread: ThreadId,
    /// Replay the durable events after this cursor; `None` replays all.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub after: Option<Cursor>,
}

/// `events/subscribe` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeResult {
    /// The thread.
    pub thread: ThreadId,
    /// The cursor of the last durable event.
    pub cursor: Cursor,
    /// How many events were replayed.
    pub replayed: u32,
}

/// One event of a thread's stream: the `params` of an `event` notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// The event's durable-log position; `None` for live-only deltas, which
    /// are never replayed (PRD section 5B.12).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cursor: Option<Cursor>,
    /// The engine generation that emitted it.
    pub generation: Generation,
    /// The thread.
    pub thread: ThreadId,
    /// What happened.
    pub payload: EventPayload,
}

/// What an event reports, adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EventPayload {
    /// The thread's metadata changed. Durable.
    ThreadUpdated {
        /// The thread.
        thread: Thread,
    },
    /// A turn started. Durable.
    TurnStarted {
        /// The turn.
        turn: Turn,
    },
    /// An item started. Durable.
    ItemStarted {
        /// The item.
        item: Item,
    },
    /// A chunk of an item's text. Live-only: its event has no cursor. `seq`
    /// restarts at 0 for every item.
    ItemDelta {
        /// The item.
        item: ItemId,
        /// The chunk's sequence number.
        seq: u64,
        /// The chunk.
        text: Content,
    },
    /// A durable partial-item checkpoint, so a client resuming mid-stream
    /// sees the partial item (PRD section 5B.12, "Events and resume").
    ItemCheckpoint {
        /// The item so far.
        item: Item,
    },
    /// An item finished; its status is terminal. Durable.
    ItemCompleted {
        /// The item.
        item: Item,
    },
    /// A server request opened. Durable.
    RequestOpened {
        /// The request.
        request: ServerRequest,
    },
    /// A server request closed for this client. Durable.
    RequestClosed {
        /// The withdrawal.
        withdrawal: Withdrawal,
    },
    /// A turn ended; its outcome is set. Durable.
    TurnCompleted {
        /// The turn.
        turn: Turn,
    },
    /// The client fell behind the durable log's horizon and must read the
    /// thread again (harness model HC-3 item 6). Reason `lagged` or
    /// `horizon`.
    Resync {
        /// Why.
        reason: Name,
    },
}
