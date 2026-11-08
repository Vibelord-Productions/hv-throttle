//! Methods, their parameters and results, and the event stream (PRD section
//! 5B.12; Rocket! plan section 5, "Protocol `rocket.app/1`").
//!
//! [`Params`] and [`ResultBody`] are adjacently tagged by `method` and
//! `body`, so a parameter object can never be read as another method's.
//!
//! The protocol grows by addition only (one major, `rocket.app/1`). The ten
//! client methods of the first cut are the base set. Every method added
//! after it is also a capability word ([`MethodName::capability`]): a
//! client that did not ask for it, or was not granted it at `initialize`,
//! gets `METHOD_NOT_FOUND` for it.

use serde::{Deserialize, Serialize};

use super::ids::{ConnectionId, Cursor, ItemId, ThreadId, TurnId};
use super::input::{
    BackgroundOwnerState, CancelReason, CloseMode, InboxDisposition, InputOwnership,
    OwnershipTransition,
};
use super::item::{Item, PagePart};
use super::request::{Answer, AnswerResult, ServerRequest, Withdrawal};
use super::thread::{Thread, Turn};
use crate::ident::{
    BoundedVec, CONTENT_MAX_BYTES, Content, Generation, LIST_MAX, Label, Limit, Name, OperationId,
    PAGE_MAX_ITEMS, Revision,
};
use crate::model::{ModelRef, WireEnum, wire_enum};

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
        /// Fork a thread at a committed boundary (client; capability
        /// `thread/fork`).
        ThreadFork = "thread/fork",
        /// List this engine's threads (client; capability `thread/list`).
        ThreadList = "thread/list",
        /// Archive or unarchive a thread (client; capability
        /// `thread/archive`).
        ThreadArchive = "thread/archive",
        /// Read a page of items from any item (client; capability
        /// `thread/page_from`).
        ThreadPageFrom = "thread/page_from",
        /// Set the next turn's model, effort, title or custom name (client;
        /// capability `thread/update`).
        ThreadUpdate = "thread/update",
        /// Queue a follow-up after the active turn (client; capability
        /// `turn/queue`).
        TurnQueue = "turn/queue",
        /// Take input ownership of a thread (client; capability
        /// `input/acquire`).
        InputAcquire = "input/acquire",
        /// Give input ownership back (client; capability `input/release`).
        InputRelease = "input/release",
        /// Hand input ownership to another connection (client; capability
        /// `input/transfer`).
        InputTransfer = "input/transfer",
        /// Read an input-bearing call's disposition by operation id
        /// (client; capability `input/status`).
        InputStatus = "input/status",
        /// End this connection, optionally draining its queued inputs
        /// (client; capability `connection/close`).
        ConnectionClose = "connection/close",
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
    /// Whether a client sends this method to the engine: every method but
    /// the five server requests and the `event` notification.
    pub fn is_client_method(self) -> bool {
        !self.is_server_request() && self != MethodName::Event
    }

    /// The capability word that grants this method, or `None` for the base
    /// set (the ten client methods of the first cut, the server requests and
    /// the notification), which needs none. A method's word is its own name.
    pub fn capability(self) -> Option<&'static str> {
        match self {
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
            | MethodName::ApprovalCommand
            | MethodName::ApprovalFileChange
            | MethodName::ApprovalPermissions
            | MethodName::InputRequest
            | MethodName::McpElicitation
            | MethodName::Event => None,
            MethodName::ThreadFork
            | MethodName::ThreadList
            | MethodName::ThreadArchive
            | MethodName::ThreadPageFrom
            | MethodName::ThreadUpdate
            | MethodName::TurnQueue
            | MethodName::InputAcquire
            | MethodName::InputRelease
            | MethodName::InputTransfer
            | MethodName::InputStatus
            | MethodName::ConnectionClose => Some(self.wire()),
        }
    }

    /// Whether a call of this method carries input, so a `read_only`
    /// connection is refused `not_input_owner` before any effect and the
    /// call ends with exactly one terminal disposition (PRD RKT-RT-2).
    pub fn is_input_bearing(self) -> bool {
        matches!(
            self,
            MethodName::TurnStart
                | MethodName::TurnQueue
                | MethodName::TurnSteer
                | MethodName::TurnInterrupt
                | MethodName::RequestAnswer
                | MethodName::ThreadFork
                | MethodName::ThreadArchive
                | MethodName::ThreadUpdate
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
    /// `thread/fork`.
    #[serde(rename = "thread/fork")]
    ThreadFork(ThreadForkParams),
    /// `thread/list`.
    #[serde(rename = "thread/list")]
    ThreadList(ThreadListParams),
    /// `thread/archive`.
    #[serde(rename = "thread/archive")]
    ThreadArchive(ThreadArchiveParams),
    /// `thread/page_from`.
    #[serde(rename = "thread/page_from")]
    ThreadPageFrom(ThreadPageFromParams),
    /// `thread/update`.
    #[serde(rename = "thread/update")]
    ThreadUpdate(ThreadUpdateParams),
    /// `turn/queue`.
    #[serde(rename = "turn/queue")]
    TurnQueue(TurnQueueParams),
    /// `input/acquire`.
    #[serde(rename = "input/acquire")]
    InputAcquire(InputAcquireParams),
    /// `input/release`.
    #[serde(rename = "input/release")]
    InputRelease(InputReleaseParams),
    /// `input/transfer`.
    #[serde(rename = "input/transfer")]
    InputTransfer(InputTransferParams),
    /// `input/status`.
    #[serde(rename = "input/status")]
    InputStatus(InputStatusParams),
    /// `connection/close`.
    #[serde(rename = "connection/close")]
    ConnectionClose(ConnectionCloseParams),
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
            Params::ThreadFork(_) => MethodName::ThreadFork,
            Params::ThreadList(_) => MethodName::ThreadList,
            Params::ThreadArchive(_) => MethodName::ThreadArchive,
            Params::ThreadPageFrom(_) => MethodName::ThreadPageFrom,
            Params::ThreadUpdate(_) => MethodName::ThreadUpdate,
            Params::TurnQueue(_) => MethodName::TurnQueue,
            Params::InputAcquire(_) => MethodName::InputAcquire,
            Params::InputRelease(_) => MethodName::InputRelease,
            Params::InputTransfer(_) => MethodName::InputTransfer,
            Params::InputStatus(_) => MethodName::InputStatus,
            Params::ConnectionClose(_) => MethodName::ConnectionClose,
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
    /// `thread/fork`.
    #[serde(rename = "thread/fork")]
    ThreadFork(ThreadForkResult),
    /// `thread/list`.
    #[serde(rename = "thread/list")]
    ThreadList(ThreadListResult),
    /// `thread/archive`: the thread with its new revision.
    #[serde(rename = "thread/archive")]
    ThreadArchive(ThreadResult),
    /// `thread/page_from`.
    #[serde(rename = "thread/page_from")]
    ThreadPageFrom(ThreadReadResult),
    /// `thread/update`: the thread with its new revision.
    #[serde(rename = "thread/update")]
    ThreadUpdate(ThreadResult),
    /// `turn/queue`.
    #[serde(rename = "turn/queue")]
    TurnQueue(TurnQueueResult),
    /// `input/acquire`.
    #[serde(rename = "input/acquire")]
    InputAcquire(InputOwnershipResult),
    /// `input/release`.
    #[serde(rename = "input/release")]
    InputRelease(InputOwnershipResult),
    /// `input/transfer`.
    #[serde(rename = "input/transfer")]
    InputTransfer(InputOwnershipResult),
    /// `input/status`.
    #[serde(rename = "input/status")]
    InputStatus(InputDispositionView),
    /// `connection/close`.
    #[serde(rename = "connection/close")]
    ConnectionClose(ConnectionCloseResult),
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
            ResultBody::ThreadFork(_) => MethodName::ThreadFork,
            ResultBody::ThreadList(_) => MethodName::ThreadList,
            ResultBody::ThreadArchive(_) => MethodName::ThreadArchive,
            ResultBody::ThreadPageFrom(_) => MethodName::ThreadPageFrom,
            ResultBody::ThreadUpdate(_) => MethodName::ThreadUpdate,
            ResultBody::TurnQueue(_) => MethodName::TurnQueue,
            ResultBody::InputAcquire(_) => MethodName::InputAcquire,
            ResultBody::InputRelease(_) => MethodName::InputRelease,
            ResultBody::InputTransfer(_) => MethodName::InputTransfer,
            ResultBody::InputStatus(_) => MethodName::InputStatus,
            ResultBody::ConnectionClose(_) => MethodName::ConnectionClose,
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
/// HC-3 item 4; the `build_log` precedent). A `part` the item does not have
/// is refused `page_part_missing`, an `offset` at or past the content's end
/// `page_out_of_range`, and an item with no pageable content at all
/// `item_not_pageable`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPageParams {
    /// The item.
    pub item: ItemId,
    /// Which content of the item; `None` is its primary content (PRD
    /// section 5B.22 rule 4).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub part: Option<PagePart>,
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
    /// An input-bearing call's disposition changed. Durable; the terminal
    /// one is the call's last (PRD RKT-RT-2).
    InputDisposition {
        /// The disposition.
        view: InputDispositionView,
    },
    /// A connection's input ownership changed. Durable.
    InputOwnership {
        /// The connection.
        connection: ConnectionId,
        /// What it may do now.
        ownership: InputOwnership,
        /// How it changed.
        transition: OwnershipTransition,
        /// For `expire`, `revoke` and `close`, the reason its queued inputs
        /// were cancelled with.
        #[serde(deserialize_with = "crate::ident::nullable")]
        cancel_reason: Option<CancelReason>,
    },
    /// The client fell behind the durable log's horizon and must read the
    /// thread again (harness model HC-3 item 6). Reason `lagged` or
    /// `horizon`.
    Resync {
        /// Why.
        reason: Name,
    },
}

/// `thread/fork` parameters: a new thread from a committed boundary (PRD
/// section 5B.19, "Forks"). The fork takes no writer lock on the parent and
/// never copies a partial item, a pending request or a pending effect. It
/// shares the parent's items up to the boundary by reference: `thread/read`
/// on the fork returns them with their original ids and their parent's
/// thread id. Refused `turn_active` when the parent's active turn holds
/// `at`, and `item_not_found`, `revision_conflict` or `generation_stale`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadForkParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread to fork.
    pub thread: ThreadId,
    /// The requested point. The engine snaps back to the latest coherent
    /// boundary at or before it.
    pub at: ItemId,
    /// The parent revision the client saw.
    pub expected_revision: Revision,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// A title for the fork.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// A custom name for the fork; refused `session_name_taken` when taken.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub custom_name: Option<Label>,
}

/// `thread/fork` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadForkResult {
    /// The new thread; its `lineage` is set.
    pub thread: Thread,
    /// `Some(at)` when the fork point moved, so the client shows the point
    /// it snapped to (PRD section 5B.19).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub snapped_from: Option<ItemId>,
}

/// `thread/list` parameters: a page of this engine's own threads, newest
/// activity first. It never lists another engine's threads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadListParams {
    /// The last thread of the previous page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub after: Option<ThreadId>,
    /// How many threads, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
    /// Whether archived threads are listed.
    pub include_archived: bool,
}

/// One thread of a `thread/list` page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSummary {
    /// The thread.
    pub thread: Thread,
    /// How many items it holds.
    pub item_count: u64,
    /// Its last activity, milliseconds since the Unix epoch.
    pub last_activity_unix_ms: u64,
    /// Server requests awaiting an answer.
    pub open_requests: u32,
    /// For a thread served by a background owner, that owner's state (PRD
    /// RKT-RT-14); `None` for the foreground thread.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub owner_state: Option<BackgroundOwnerState>,
}

/// `thread/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadListResult {
    /// The page.
    pub threads: BoundedVec<ThreadSummary, PAGE_MAX_ITEMS>,
    /// The last thread of this page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<ThreadId>,
}

/// `thread/archive` parameters: set or clear `archived_at_unix_ms`. Refused
/// `turn_active` while a turn runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadArchiveParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// `true` archives, `false` unarchives.
    pub archive: bool,
}

wire_enum! {
    /// Which way a page walks.
    pub enum PageDirection {
        /// Toward newer items.
        Forward = "forward",
        /// Toward older items.
        Backward = "backward",
    }
}

wire_enum! {
    /// Which items a page walks.
    pub enum BranchScope {
        /// The active path: parent links from the head.
        ActivePath = "active_path",
        /// The whole log, in append order.
        All = "all",
    }
}

/// `thread/page_from` parameters: a page of items starting at any item (PRD
/// RKT-RT-2: other front ends attach and page from any item). The result is
/// a `thread/read` result whose `next` is the next item in `direction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadPageFromParams {
    /// The thread.
    pub thread: ThreadId,
    /// The first item of the page, included.
    pub item: ItemId,
    /// Which way to walk.
    pub direction: PageDirection,
    /// Which items to walk.
    pub scope: BranchScope,
    /// How many items, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
}

/// `thread/update` parameters: the next turn's model or effort, the title or
/// the custom name. The running turn is unchanged (hypervibe PR #50, "Model
/// for next turn"). A model must be a qualified catalog entry
/// (`model_unqualified` or `model_unknown` otherwise) and an effort one of
/// that model's efforts (`effort_unknown`), checked before anything is
/// written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadUpdateParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// A new model; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// A new effort; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
    /// A new title; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// A new custom name; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub custom_name: Option<Label>,
    /// Clear the thread's model, since `None` means "leave as is".
    pub clear_model: bool,
    /// Clear the thread's effort.
    pub clear_effort: bool,
}

/// `turn/queue` parameters: the same as `turn/start`. A follow-up accepted
/// while a turn is active starts after it, in queue order; it is distinct
/// from a steer. With no turn active it behaves as `turn/start`.
pub type TurnQueueParams = TurnStartParams;

/// `turn/queue` result: the follow-up's disposition, `queued` unless no turn
/// was active. The `turn_started` event names its turn later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnQueueResult {
    /// The disposition.
    pub view: InputDispositionView,
}

/// `input/acquire` parameters: take input ownership of a thread. On the
/// bridge, Lanes' `take_input` becomes this method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputAcquireParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
}

/// `input/release` parameters: give input ownership back. On the bridge,
/// Lanes' `release_input` becomes this method.
pub type InputReleaseParams = InputAcquireParams;

/// `input/transfer` parameters: hand input ownership to another connection.
/// The sender is downgraded to `read_only` in the same journaled step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputTransferParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The connection that takes input.
    pub to: ConnectionId,
}

/// The result of `input/acquire`, `input/release` and `input/transfer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputOwnershipResult {
    /// The thread.
    pub thread: ThreadId,
    /// The caller's own connection, as the engine knows it.
    pub connection: ConnectionId,
    /// What the caller may do now.
    pub ownership: InputOwnership,
    /// How many connections hold input now. Several may; one approval
    /// answer still wins.
    pub holders: u32,
}

/// `input/status` parameters: the disposition of an earlier input-bearing
/// call, by operation id (PRD RKT-RT-2: query, never resend). It has no
/// effect. A resend of a known operation id to its original method returns
/// the original result instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputStatusParams {
    /// The call asked about.
    pub operation_id: OperationId,
}

/// Where an input-bearing call is: the result of `input/status` and the body
/// of the `input_disposition` event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputDispositionView {
    /// The call.
    pub operation_id: OperationId,
    /// The input-bearing method it was.
    pub method: MethodName,
    /// Its disposition (contract value `inbox.disposition`).
    pub disposition: InboxDisposition,
    /// Why it was cancelled, when it was.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cancel_reason: Option<CancelReason>,
    /// The committed item, once absorbed or delivered.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub item: Option<ItemId>,
    /// When it committed, milliseconds since the Unix epoch.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub committed_at_unix_ms: Option<u64>,
}

/// `connection/close` parameters: end this connection. `drain` delivers its
/// queued inputs in order first and closes after the last terminal
/// disposition; an input-bearing call on a draining connection is refused
/// `input_draining`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionCloseParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// Close now or drain first.
    pub mode: CloseMode,
}

/// `connection/close` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionCloseResult {
    /// The closed connection.
    pub connection: ConnectionId,
    /// How it closes.
    pub mode: CloseMode,
    /// Inputs still queued at the time of the call.
    pub queued: u32,
}
