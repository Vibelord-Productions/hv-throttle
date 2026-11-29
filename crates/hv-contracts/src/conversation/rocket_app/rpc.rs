//! JSON-RPC 2.0 frames (Rocket! plan section 5: strict JSON-RPC 2.0 with
//! `jsonrpc` kept).
//!
//! The lanes2 schema subset has no untagged unions, so the four frames are
//! four strict objects, and [`Message`] has no serde form of its own when
//! decoding: the codec finds the frame by the members present, then decodes
//! that frame strictly ([`super::codec`]).

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use super::JSONRPC;
use super::method::{Event, MethodName, Params, ResultBody};
use crate::ident::{Generation, Name, OperationId, Revision, ShortText};

/// JSON-RPC's parse error.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC's invalid request.
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC's method not found.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC's invalid params.
pub const INVALID_PARAMS: i64 = -32602;
/// Rocket!'s refusal code; [`ErrorData::reason`] says why.
pub const ROCKET_ERROR: i64 = -32000;

/// Every `data.reason` a refusal carries, sorted. Each is a [`ROCKET_ERROR`]
/// except `capability_missing`, which is [`METHOD_NOT_FOUND`]: the method
/// exists but was not negotiated. `not_admitted` is Throttle's typed T9
/// refusal, never a rate limit. `operation_conflict` refuses an operation id
/// the caller's scope already holds with another method, target or payload,
/// and echoes that id in [`ErrorData::operation_id`]; `operation_not_found`
/// refuses an operation id another scope holds and carries nothing of it
/// (BEY-7551; hypervibe #135, "Retry means the same request").
/// `not_receiver` refuses an answer to a Result card from anyone but its
/// receiver, before it reaches Work (RK2; Work's own word for the rule).
/// `queue_full` refuses a `turn/queue` when the thread already holds the
/// most follow-ups the setting `engine.queue_max_per_thread` allows.
/// `threads_full` refuses a `thread/start` when the session already holds the
/// most conversations the setting `engine.threads_max_per_session` allows,
/// counting every thread it has started; nothing of the start is recorded.
/// `store_unavailable` refuses a mutating call while the journal cannot
/// commit: new effects wait for the store, never run unjournaled (PRD
/// section 5B.20; SPEC-TURN T3).
/// `cursor_of_another_thread` refuses a cursor that names another thread's
/// event. It is a routing error, never a replay horizon or a retry signal.
/// `standing_answer_from_view` ([`STANDING_ANSWER_FROM_VIEW`]) refuses a
/// standing answer (`allow_always`, `allow_tool`, `allow_all_tools`) from a
/// connection whose grant is not the terminal's drive grant: a page or a
/// phone shows the offer as status and answers none (VIBE-3724). The host
/// decides it from the answering connection's grant, never from the answer's
/// `answered_via`.
/// `model_service_unreachable` ([`MODEL_SERVICE_UNREACHABLE`]) refuses a
/// `turn/start` at once when the model service cannot be reached: the
/// catalogue read answers Unreachable, so the turn has no model. Nothing of
/// the turn is recorded. It is not the exec ending `throttle_unreachable`,
/// whose one meaning is a wait that reached its bound (VIBE-3832).
pub const ERROR_REASONS: &[&str] = &[
    "agent_not_found",
    "body_too_large",
    "capability_missing",
    "commission_sealed",
    "commission_terms_missing",
    "cursor_of_another_thread",
    "effort_unknown",
    "generation_stale",
    "input_draining",
    "item_not_found",
    "item_not_pageable",
    "model_service_unreachable",
    "model_unknown",
    "model_unqualified",
    "not_admitted",
    "not_input_owner",
    "not_receiver",
    "operation_conflict",
    "operation_not_found",
    "page_out_of_range",
    "page_part_missing",
    "policy_refused",
    "queue_full",
    "read_only",
    "request_closed",
    "revision_conflict",
    "run_not_found",
    "session_name_taken",
    "standing_answer_from_view",
    "store_unavailable",
    "thread_archived",
    "thread_not_found",
    "threads_full",
    "turn_active",
    "turn_not_active",
    "work_refused",
    "work_unavailable",
];

/// The refusal of a standing answer from a connection that is not the
/// terminal's (VIBE-3724): one of [`ERROR_REASONS`].
pub const STANDING_ANSWER_FROM_VIEW: &str = "standing_answer_from_view";

/// The refusal of a `turn/start` while the model service cannot be reached
/// (row A-FIRST-TURN-WHOSE-MODEL-SERVICE-IS-AWAY-IS-TOLD-SO): one of
/// [`ERROR_REASONS`].
pub const MODEL_SERVICE_UNREACHABLE: &str = "model_service_unreachable";

/// The `jsonrpc` member: always the string `2.0`. Anything else is refused
/// as an unknown variant (the schema says `{"const": "2.0"}`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct JsonRpcTag;

impl Serialize for JsonRpcTag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(JSONRPC)
    }
}

struct JsonRpcTagVisitor;

impl Visitor<'_> for JsonRpcTagVisitor {
    type Value = JsonRpcTag;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the string {JSONRPC:?}")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<JsonRpcTag, E> {
        if value == JSONRPC {
            Ok(JsonRpcTag)
        } else {
            Err(E::custom(format_args!(
                "unknown variant `{value}`, expected `{JSONRPC}`"
            )))
        }
    }
}

impl<'de> Deserialize<'de> for JsonRpcTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(JsonRpcTagVisitor)
    }
}

/// A request: a client method, or a server request the engine sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Always `2.0`.
    pub jsonrpc: JsonRpcTag,
    /// The request id; its response carries the same id.
    pub id: u64,
    /// The method; it must be the method of `params`.
    pub method: MethodName,
    /// The parameters.
    pub params: Params,
}

impl Request {
    /// A request whose `method` is the method of `params`.
    pub fn new(id: u64, params: Params) -> Request {
        Request {
            jsonrpc: JsonRpcTag,
            id,
            method: params.method(),
            params,
        }
    }
}

/// A successful response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// Always `2.0`.
    pub jsonrpc: JsonRpcTag,
    /// The id of the request answered.
    pub id: u64,
    /// The result.
    pub result: ResultBody,
}

impl Response {
    /// A response to request `id`.
    pub fn new(id: u64, result: ResultBody) -> Response {
        Response {
            jsonrpc: JsonRpcTag,
            id,
            result,
        }
    }
}

/// An error response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorResponse {
    /// Always `2.0`.
    pub jsonrpc: JsonRpcTag,
    /// The id of the request refused; `None` when it could not be read.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub id: Option<u64>,
    /// The error.
    pub error: RpcError,
}

impl ErrorResponse {
    /// An error response to request `id`.
    pub fn new(id: Option<u64>, error: RpcError) -> ErrorResponse {
        ErrorResponse {
            jsonrpc: JsonRpcTag,
            id,
            error,
        }
    }
}

/// A JSON-RPC error object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcError {
    /// One of [`PARSE_ERROR`], [`INVALID_REQUEST`], [`METHOD_NOT_FOUND`],
    /// [`INVALID_PARAMS`] or [`ROCKET_ERROR`].
    pub code: i64,
    /// What happened, for a person.
    pub message: ShortText,
    /// Machine-readable detail, set with [`ROCKET_ERROR`].
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub data: Option<ErrorData>,
}

/// Machine-readable detail of a [`ROCKET_ERROR`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorData {
    /// One of [`ERROR_REASONS`].
    pub reason: Name,
    /// The engine's current generation, when the reason is about one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub generation: Option<Generation>,
    /// The current revision, when the reason is about one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub revision: Option<Revision>,
    /// The refused call's operation id, echoed on a refusal of an
    /// input-bearing call so a client can read it with `input/status` (PRD
    /// RKT-RT-2), and on `operation_conflict`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub operation_id: Option<OperationId>,
}

/// A notification: one event of the item stream. Its method is always
/// `event`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notification {
    /// Always `2.0`.
    pub jsonrpc: JsonRpcTag,
    /// Always [`MethodName::Event`].
    pub method: MethodName,
    /// The event.
    pub params: Event,
}

impl Notification {
    /// The `event` notification for `event`.
    pub fn new(event: Event) -> Notification {
        Notification {
            jsonrpc: JsonRpcTag,
            method: MethodName::Event,
            params: event,
        }
    }
}

/// Any `rocket.app/1` message.
///
/// The event-carrying notification is boxed so the enum stays small; serde
/// sees through the box, so the wire form is unchanged.
///
/// `Response` carries its `ResultBody` inline, and the result set's growth
/// (the run's result variants) puts it past clippy's size gap from `Request`.
/// No single result variant dominates, so there is nothing narrow to box, and
/// boxing `Response` itself would change every construction and struct pattern
/// across the engine, the agent and the client for no wire change. A message is
/// a short-lived frame, built and moved once per send or receive, so the size
/// costs nothing that matters (integration, hv-contracts custodian, 15 Nov 2026).
/// An expectation, not an allow (the board's rule): it reads red the day the
/// lint stops firing, so Rocket!'s `Response(Box<Response>)` change removes it.
#[expect(
    clippy::large_enum_variant,
    reason = "Response carries ResultBody inline; boxing it would rewrite every construction and struct pattern for no wire change"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A request.
    Request(Request),
    /// A successful response.
    Response(Response),
    /// An error response.
    Error(ErrorResponse),
    /// A notification.
    Notification(Box<Notification>),
}

impl Message {
    /// A notification frame.
    pub fn notification(notification: Notification) -> Self {
        Message::Notification(Box::new(notification))
    }

    /// The frame kind: `request`, `response`, `error` or `notification`.
    pub fn kind(&self) -> &'static str {
        match self {
            Message::Request(_) => "request",
            Message::Response(_) => "response",
            Message::Error(_) => "error",
            Message::Notification(_) => "notification",
        }
    }
}

impl Serialize for Message {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Message::Request(request) => request.serialize(serializer),
            Message::Response(response) => response.serialize(serializer),
            Message::Error(error) => error.serialize(serializer),
            Message::Notification(notification) => notification.serialize(serializer),
        }
    }
}
