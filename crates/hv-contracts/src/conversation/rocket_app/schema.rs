//! The `rocket.app/1` schema export inside the lanes2 schema subset (PRD
//! section 5B.12, "Transports and schema"; harness model HC-3 item 3).
//!
//! Hand-written, mirroring `lanes-protocol` `src/schema/mod.rs` at bw-tools
//! `3f5742997d` so a later merge is mechanical. The subset is JSON Schema
//! draft 2020-12 restricted to `$schema`, `$id`, `title`, `description`,
//! `type`, `properties`, `required`, `additionalProperties`, `enum`,
//! `const`, `minLength`, `maxLength`, `minimum`, `maximum`, `maxItems`,
//! `items`, `oneOf`, `x-lanes-max-bytes` and `x-lanes-alphabet`. Every
//! document is self-contained (no `$ref`), so a generated decoder needs no
//! registry. Every object is strict, every string has an alphabet and a byte
//! bound, every array has `maxItems`, and every member is required: a member
//! that may be empty is `oneOf [<schema>, {"type": "null"}]` and present as
//! `null` (lanes2 FC-T1).
//!
//! The export is checked in under `crates/hv-contracts/schema/conversation/
//! rocket.app/` and `tests/schema_drift.rs` regenerates and compares it.

use serde_json::{Map, Value, json};

use super::JSONRPC;
use super::ids::{ConnectionId, Cursor, ItemId, RequestId, ThreadId, TurnId};
use super::item::{
    ActionId, ApprovalBody, ErrorBody, FileChangeBody, Item, ItemBody, ItemKind, MessageBody,
    ReasoningBody, ReasoningOrigin, ToolBody,
};
use super::method::{
    Event, EventPayload, InitializeParams, InitializeResult, ItemPageParams, ItemPageResult,
    MethodName, Params, ResultBody, SubscribeParams, SubscribeResult, ThreadReadParams,
    ThreadReadResult, ThreadResult, ThreadResumeParams, ThreadStartParams, TurnInterruptParams,
    TurnResult, TurnStartParams, TurnSteerParams,
};
use super::outcome::TurnOutcome;
use super::request::{
    Answer, AnswerBody, AnswerOutcome, AnswerResult, ApprovalCommand, ApprovalFileChange,
    ApprovalPermissions, ElicitationField, ElicitationValue, InputRequest, McpElicitation,
    ServerRequest, ServerRequestPayload, Withdrawal,
};
use super::rpc::{ErrorData, ErrorResponse, JsonRpcTag, Notification, Request, Response, RpcError};
use super::thread::{Thread, Turn};
use crate::ident::{
    BoundedVec, Content, DIGEST_BYTES, Digest, Generation, Id, LIST_MAX, Label, Limit, Name,
    OPERATION_ID_BYTES, Opaque, OperationId, PAGE_MAX_ITEMS, PROMPT_OPTIONS_MAX, Revision,
    ShortText, Text, Token,
};
use crate::model::{ModelRef, WireEnum};

pub use crate::ident::{ALPHABET_PAYLOAD_DIGEST, ALPHABET_TEXT, ALPHABET_TOKEN};

/// A type with a JSON Schema for its wire form.
pub trait WireSchema {
    /// The schema, inline.
    fn schema() -> Value;
}

/// A top-level wire document exported to its own schema file.
pub trait WireDocument: WireSchema {
    /// File stem: `<NAME>.schema.json`.
    const NAME: &'static str;
    /// Human title written into the schema.
    const TITLE: &'static str;
}

/// The JSON Schema dialect every exported file declares.
pub const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// The file name of a document's schema.
pub fn file_name(name: &str) -> String {
    format!("{name}.schema.json")
}

/// One member of an object schema.
pub struct Field {
    name: &'static str,
    schema: Value,
}

/// A required member of type `T`.
pub fn required<T: WireSchema>(name: &'static str) -> Field {
    Field {
        name,
        schema: T::schema(),
    }
}

/// A required member with an explicit schema.
pub fn required_schema(name: &'static str, schema: Value) -> Field {
    Field { name, schema }
}

/// A required member of type `T` that may be `null`: the schema of every
/// `Option` field.
pub fn required_nullable<T: WireSchema>(name: &'static str) -> Field {
    required_schema(name, nullable::<T>())
}

/// `oneOf: [<T>, {"type": "null"}]`: a value of `T` or `null`.
pub fn nullable<T: WireSchema>() -> Value {
    json!({ "oneOf": [T::schema(), { "type": "null" }] })
}

/// A strict object: every member required, unknown members refused.
pub fn object(fields: Vec<Field>) -> Value {
    let mut properties = Map::new();
    let mut names = Vec::new();
    for field in fields {
        names.push(Value::from(field.name));
        properties.insert(field.name.to_owned(), field.schema);
    }
    json!({
        "type": "object",
        "properties": Value::Object(properties),
        "required": Value::Array(names),
        "additionalProperties": false
    })
}

/// The string enum of a [`WireEnum`].
pub fn enum_schema<E: WireEnum>() -> Value {
    let names: Vec<Value> = E::ALL
        .iter()
        .map(|variant| Value::from(variant.wire()))
        .collect();
    json!({ "type": "string", "enum": names })
}

/// An adjacently tagged enum (`{"<tag>": "<variant>", "<content>": {...}}`)
/// as a `oneOf` of strict objects, one per variant.
pub fn tagged(tag: &'static str, content: &'static str, variants: Vec<(&str, Value)>) -> Value {
    let options: Vec<Value> = variants
        .into_iter()
        .map(|(name, body)| {
            object(vec![
                required_schema(tag, json!({ "const": name })),
                required_schema(content, body),
            ])
        })
        .collect();
    json!({ "oneOf": options })
}

/// The schema of an empty body: `{}`.
fn empty() -> Value {
    object(Vec::new())
}

/// Wrap a document's schema with the dialect, id and title.
pub fn document<T: WireDocument>() -> (String, Value) {
    let mut schema = match T::schema() {
        Value::Object(map) => map,
        other => {
            let mut map = Map::new();
            map.insert("oneOf".to_owned(), Value::Array(vec![other]));
            map
        }
    };
    schema.insert("$schema".to_owned(), Value::from(DIALECT));
    schema.insert("$id".to_owned(), Value::from(file_name(T::NAME)));
    schema.insert("title".to_owned(), Value::from(T::TITLE));
    (file_name(T::NAME), Value::Object(schema))
}

/// Every exported document as `(file name, schema)`, in export order: the
/// four frames, then the event, item, thread, turn, turn outcome, server
/// request, answer and withdrawal documents. The frame documents embed every
/// method's parameters and results, so a decoder generated from
/// `rpc_request` decodes every method.
pub fn documents() -> Vec<(String, Value)> {
    vec![
        document::<Request>(),
        document::<Response>(),
        document::<ErrorResponse>(),
        document::<Notification>(),
        document::<Event>(),
        document::<Item>(),
        document::<Thread>(),
        document::<Turn>(),
        document::<TurnOutcome>(),
        document::<ServerRequest>(),
        document::<Answer>(),
        document::<Withdrawal>(),
    ]
}

/// The schema of the document named `name` (a file stem or a file name).
pub fn schema_by_name(name: &str) -> Option<Value> {
    let wanted = if name.ends_with(".schema.json") {
        name.to_owned()
    } else {
        file_name(name)
    };
    documents()
        .into_iter()
        .find(|(file, _)| *file == wanted)
        .map(|(_, schema)| schema)
}

/// The exact bytes of an exported schema file: pretty JSON with every
/// object's keys sorted, two-space indent, and a final newline. Keys are
/// sorted here, not by serde_json's map, so the bytes do not depend on its
/// `preserve_order` feature.
pub fn render(schema: &Value) -> String {
    let mut text =
        serde_json::to_string_pretty(&sorted(schema)).unwrap_or_else(|_| String::from("null"));
    text.push('\n');
    text
}

fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys {
                out.insert(key.clone(), sorted(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

// Scalars and bounded values.

impl WireSchema for bool {
    fn schema() -> Value {
        json!({ "type": "boolean" })
    }
}

impl WireSchema for u32 {
    fn schema() -> Value {
        json!({ "type": "integer", "minimum": 0, "maximum": u32::MAX })
    }
}

impl WireSchema for u64 {
    fn schema() -> Value {
        json!({ "type": "integer", "minimum": 0 })
    }
}

impl WireSchema for i64 {
    fn schema() -> Value {
        json!({ "type": "integer", "minimum": i64::MIN, "maximum": i64::MAX })
    }
}

impl<const MAX: usize> WireSchema for Token<MAX> {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX,
            "x-lanes-max-bytes": MAX,
            "x-lanes-alphabet": ALPHABET_TOKEN
        })
    }
}

impl<const MAX: usize> WireSchema for Text<MAX> {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX,
            "x-lanes-max-bytes": MAX,
            "x-lanes-alphabet": ALPHABET_TEXT
        })
    }
}

impl WireSchema for Digest {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": DIGEST_BYTES,
            "maxLength": DIGEST_BYTES,
            "x-lanes-max-bytes": DIGEST_BYTES,
            "x-lanes-alphabet": ALPHABET_PAYLOAD_DIGEST
        })
    }
}

impl WireSchema for OperationId {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": OPERATION_ID_BYTES,
            "maxLength": OPERATION_ID_BYTES,
            "x-lanes-max-bytes": OPERATION_ID_BYTES,
            "x-lanes-alphabet": ALPHABET_TOKEN
        })
    }
}

impl<T: WireSchema, const MAX: usize> WireSchema for BoundedVec<T, MAX> {
    fn schema() -> Value {
        json!({ "type": "array", "items": T::schema(), "maxItems": MAX })
    }
}

impl<const MAX: usize> WireSchema for Limit<MAX> {
    fn schema() -> Value {
        json!({ "type": "integer", "minimum": 1, "maximum": MAX })
    }
}

impl WireSchema for JsonRpcTag {
    fn schema() -> Value {
        json!({ "const": JSONRPC })
    }
}

macro_rules! transparent {
    ($($name:ty => $inner:ty),* $(,)?) => {
        $(
            impl WireSchema for $name {
                fn schema() -> Value {
                    <$inner>::schema()
                }
            }
        )*
    };
}

transparent!(
    Generation => u64,
    Revision => u64,
    ThreadId => Id,
    TurnId => Id,
    ItemId => Id,
    RequestId => Id,
    ConnectionId => Id,
    Cursor => Opaque,
);

macro_rules! wire_enum_schemas {
    ($($name:ty),* $(,)?) => {
        $(
            impl WireSchema for $name {
                fn schema() -> Value {
                    enum_schema::<$name>()
                }
            }
        )*
    };
}

wire_enum_schemas!(
    crate::model::Engine,
    crate::model::RequestClass,
    crate::model::ReasoningForm,
    crate::model::RiskFlag,
    super::item::ItemStatus,
    super::item::ItemKind,
    super::item::MessageRole,
    super::item::ApprovalKind,
    super::item::ApprovalDecision,
    super::thread::TurnState,
    super::outcome::Execution,
    super::outcome::Validation,
    super::outcome::Durability,
    super::outcome::Delivery,
    super::outcome::Effects,
    super::request::WithdrawalReason,
    MethodName,
);

macro_rules! document {
    ($($name:ty => $file:literal, $title:literal;)*) => {
        $(
            impl WireDocument for $name {
                const NAME: &'static str = $file;
                const TITLE: &'static str = concat!($title, " rocket.app/1 (PRD 5B.12)");
            }
        )*
    };
}

document!(
    Request => "rpc_request", "JSON-RPC request";
    Response => "rpc_response", "JSON-RPC response";
    ErrorResponse => "rpc_error", "JSON-RPC error response";
    Notification => "rpc_notification", "JSON-RPC notification";
    Event => "event", "Event";
    Item => "item", "Item";
    Thread => "thread", "Thread";
    Turn => "turn", "Turn";
    TurnOutcome => "turn_outcome", "Turn outcome";
    ServerRequest => "server_request", "Server request";
    Answer => "answer", "Answer";
    Withdrawal => "withdrawal", "Withdrawal";
);

// Model.

impl WireSchema for ModelRef {
    fn schema() -> Value {
        object(vec![
            required::<Name>("pool"),
            required::<Name>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

// Items.

impl WireSchema for Item {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required_nullable::<ItemId>("parent"),
            required::<crate::model::Engine>("engine"),
            required_nullable::<ModelRef>("requested_model"),
            required_nullable::<ModelRef>("served_model"),
            required::<u64>("started_at_unix_ms"),
            required_nullable::<u64>("completed_at_unix_ms"),
            required::<super::item::ItemStatus>("status"),
            required::<BoundedVec<ActionId, LIST_MAX>>("actions"),
            required::<ItemBody>("body"),
        ])
    }
}

impl WireSchema for ItemBody {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                (ItemKind::Message.wire(), MessageBody::schema()),
                (ItemKind::Reasoning.wire(), ReasoningBody::schema()),
                (ItemKind::Tool.wire(), ToolBody::schema()),
                (ItemKind::FileChange.wire(), FileChangeBody::schema()),
                (ItemKind::Approval.wire(), ApprovalBody::schema()),
                (ItemKind::Error.wire(), ErrorBody::schema()),
            ],
        )
    }
}

impl WireSchema for MessageBody {
    fn schema() -> Value {
        object(vec![
            required::<super::item::MessageRole>("role"),
            required_nullable::<Content>("text"),
            required::<bool>("truncated"),
        ])
    }
}

impl WireSchema for ReasoningOrigin {
    fn schema() -> Value {
        object(vec![
            required::<Name>("provider"),
            required::<Name>("model"),
            required::<crate::model::Engine>("engine"),
        ])
    }
}

impl WireSchema for ReasoningBody {
    fn schema() -> Value {
        object(vec![
            required::<crate::model::ReasoningForm>("form"),
            required::<ReasoningOrigin>("origin"),
            required_nullable::<Content>("text"),
            required_nullable::<u64>("opaque_bytes"),
            required_nullable::<Name>("reasoning_scope"),
        ])
    }
}

impl WireSchema for ToolBody {
    fn schema() -> Value {
        object(vec![
            required::<Name>("tool"),
            required::<Label>("summary"),
            required::<Id>("call_id"),
            required_nullable::<Content>("output"),
            required_nullable::<i64>("exit_code"),
            required_nullable::<u64>("duration_ms"),
            required::<bool>("truncated"),
            required_nullable::<Id>("attempt"),
        ])
    }
}

impl WireSchema for FileChangeBody {
    fn schema() -> Value {
        object(vec![
            required::<Label>("path"),
            required::<u64>("added"),
            required::<u64>("removed"),
            required_nullable::<Content>("diff"),
            required::<bool>("truncated"),
        ])
    }
}

impl WireSchema for ApprovalBody {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<Revision>("revision"),
            required::<super::item::ApprovalKind>("kind"),
            required::<Label>("summary"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
            required_nullable::<super::item::ApprovalDecision>("decision"),
        ])
    }
}

impl WireSchema for ErrorBody {
    fn schema() -> Value {
        object(vec![
            required::<Name>("code"),
            required::<ShortText>("message"),
        ])
    }
}

// Threads, turns and outcomes.

impl WireSchema for Thread {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("id"),
            required::<Revision>("revision"),
            required::<Generation>("generation"),
            required_nullable::<Label>("title"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
            required::<u64>("created_at_unix_ms"),
            required_nullable::<ItemId>("head"),
            required_nullable::<TurnId>("active_turn"),
        ])
    }
}

impl WireSchema for Turn {
    fn schema() -> Value {
        object(vec![
            required::<TurnId>("id"),
            required::<ThreadId>("thread"),
            required::<Generation>("generation"),
            required::<super::thread::TurnState>("state"),
            required::<u64>("started_at_unix_ms"),
            required_nullable::<u64>("completed_at_unix_ms"),
            required_nullable::<TurnOutcome>("outcome"),
        ])
    }
}

impl WireSchema for TurnOutcome {
    fn schema() -> Value {
        use super::outcome::{Delivery, Durability, Effects, Execution, Validation};
        object(vec![
            required::<Execution>("execution"),
            required::<Validation>("validation"),
            required::<Durability>("durability"),
            required::<Delivery>("delivery"),
            required::<Effects>("effects"),
            required_nullable::<Name>("reason"),
        ])
    }
}

// Server requests and answers.

/// A server request whose payload is restricted to the kinds in `only`
/// (all five when `only` is empty).
fn server_request_schema(only: &[&str]) -> Value {
    object(vec![
        required::<RequestId>("request"),
        required::<Revision>("revision"),
        required::<ThreadId>("thread"),
        required::<TurnId>("turn"),
        required_nullable::<ItemId>("item"),
        required::<Generation>("generation"),
        required::<u64>("opened_at_unix_ms"),
        required_schema("payload", server_request_payload_schema(only)),
    ])
}

fn server_request_payload_schema(only: &[&str]) -> Value {
    let variants: Vec<(&str, Value)> = [
        (MethodName::ApprovalCommand, ApprovalCommand::schema()),
        (MethodName::ApprovalFileChange, ApprovalFileChange::schema()),
        (
            MethodName::ApprovalPermissions,
            ApprovalPermissions::schema(),
        ),
        (MethodName::InputRequest, InputRequest::schema()),
        (MethodName::McpElicitation, McpElicitation::schema()),
    ]
    .into_iter()
    .map(|(method, schema)| (method.wire(), schema))
    .filter(|(kind, _)| only.is_empty() || only.contains(kind))
    .collect();
    tagged("kind", "body", variants)
}

impl WireSchema for ServerRequest {
    fn schema() -> Value {
        server_request_schema(&[])
    }
}

impl WireSchema for ServerRequestPayload {
    fn schema() -> Value {
        server_request_payload_schema(&[])
    }
}

impl WireSchema for ApprovalCommand {
    fn schema() -> Value {
        object(vec![
            required::<Label>("command"),
            required_nullable::<Label>("cwd"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
            required::<Name>("tool"),
        ])
    }
}

impl WireSchema for ApprovalFileChange {
    fn schema() -> Value {
        object(vec![
            required::<Label>("path"),
            required::<u64>("added"),
            required::<u64>("removed"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
        ])
    }
}

impl WireSchema for ApprovalPermissions {
    fn schema() -> Value {
        object(vec![
            required::<Name>("tool"),
            required_nullable::<Label>("specifier"),
            required::<ShortText>("reason"),
        ])
    }
}

impl WireSchema for InputRequest {
    fn schema() -> Value {
        object(vec![
            required::<ShortText>("question"),
            required::<BoundedVec<Label, PROMPT_OPTIONS_MAX>>("options"),
            required::<bool>("free_text"),
        ])
    }
}

impl WireSchema for McpElicitation {
    fn schema() -> Value {
        object(vec![
            required::<Name>("server"),
            required::<ShortText>("message"),
            required::<BoundedVec<ElicitationField, LIST_MAX>>("fields"),
        ])
    }
}

impl WireSchema for ElicitationField {
    fn schema() -> Value {
        object(vec![
            required::<Name>("name"),
            required::<Label>("label"),
            required::<bool>("required"),
            required::<bool>("secret"),
        ])
    }
}

impl WireSchema for Answer {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<Revision>("revision"),
            required::<OperationId>("operation_id"),
            required::<Generation>("expected_generation"),
            required::<AnswerBody>("body"),
        ])
    }
}

impl WireSchema for AnswerBody {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("approval", super::item::ApprovalDecision::schema()),
                (
                    "input",
                    object(vec![
                        required_nullable::<u32>("choice"),
                        required_nullable::<ShortText>("text"),
                    ]),
                ),
                (
                    "elicitation",
                    object(vec![required::<BoundedVec<ElicitationValue, LIST_MAX>>(
                        "values",
                    )]),
                ),
                ("cancel", empty()),
            ],
        )
    }
}

impl WireSchema for ElicitationValue {
    fn schema() -> Value {
        object(vec![
            required::<Name>("name"),
            required::<ShortText>("value"),
        ])
    }
}

impl WireSchema for AnswerResult {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<Revision>("revision"),
            required::<AnswerOutcome>("outcome"),
        ])
    }
}

impl WireSchema for AnswerOutcome {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("committed", empty()),
                ("superseded", object(vec![required::<Revision>("revision")])),
                ("withdrawn", empty()),
                ("stale_generation", empty()),
            ],
        )
    }
}

impl WireSchema for Withdrawal {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<Revision>("revision"),
            required::<super::request::WithdrawalReason>("reason"),
        ])
    }
}

// Methods.

/// The schema of the parameters of `method`, or `None` for `event`.
fn params_schema(method: MethodName) -> Option<Value> {
    let server_request = |method: MethodName| server_request_schema(&[method.wire()]);
    Some(match method {
        MethodName::Initialize => InitializeParams::schema(),
        MethodName::ThreadStart => ThreadStartParams::schema(),
        MethodName::ThreadResume => ThreadResumeParams::schema(),
        MethodName::ThreadRead => ThreadReadParams::schema(),
        MethodName::ItemPage => ItemPageParams::schema(),
        MethodName::TurnStart => TurnStartParams::schema(),
        MethodName::TurnSteer => TurnSteerParams::schema(),
        MethodName::TurnInterrupt => TurnInterruptParams::schema(),
        MethodName::RequestAnswer => Answer::schema(),
        MethodName::EventsSubscribe => SubscribeParams::schema(),
        MethodName::ApprovalCommand
        | MethodName::ApprovalFileChange
        | MethodName::ApprovalPermissions
        | MethodName::InputRequest
        | MethodName::McpElicitation => server_request(method),
        MethodName::Event => return None,
    })
}

/// The schema of the result of `method`, or `None` for `event`.
fn result_schema(method: MethodName) -> Option<Value> {
    Some(match method {
        MethodName::Initialize => InitializeResult::schema(),
        MethodName::ThreadStart | MethodName::ThreadResume => ThreadResult::schema(),
        MethodName::ThreadRead => ThreadReadResult::schema(),
        MethodName::ItemPage => ItemPageResult::schema(),
        MethodName::TurnStart | MethodName::TurnSteer | MethodName::TurnInterrupt => {
            TurnResult::schema()
        }
        MethodName::RequestAnswer => AnswerResult::schema(),
        MethodName::EventsSubscribe => SubscribeResult::schema(),
        MethodName::ApprovalCommand
        | MethodName::ApprovalFileChange
        | MethodName::ApprovalPermissions
        | MethodName::InputRequest
        | MethodName::McpElicitation => Answer::schema(),
        MethodName::Event => return None,
    })
}

impl WireSchema for Params {
    fn schema() -> Value {
        let variants = MethodName::ALL
            .iter()
            .filter_map(|method| params_schema(*method).map(|schema| (method.wire(), schema)))
            .collect();
        tagged("method", "body", variants)
    }
}

impl WireSchema for ResultBody {
    fn schema() -> Value {
        let variants = MethodName::ALL
            .iter()
            .filter_map(|method| result_schema(*method).map(|schema| (method.wire(), schema)))
            .collect();
        tagged("method", "body", variants)
    }
}

impl WireSchema for InitializeParams {
    fn schema() -> Value {
        object(vec![
            required::<Name>("protocol"),
            required::<u32>("version"),
            required::<Name>("client"),
            required::<BoundedVec<Name, LIST_MAX>>("capabilities"),
        ])
    }
}

impl WireSchema for InitializeResult {
    fn schema() -> Value {
        object(vec![
            required::<Name>("protocol"),
            required::<u32>("version"),
            required::<Generation>("engine_generation"),
            required::<BoundedVec<Name, LIST_MAX>>("capabilities"),
            required::<u64>("max_body_bytes"),
            required::<bool>("pages"),
        ])
    }
}

impl WireSchema for ThreadStartParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required_nullable::<Label>("title"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

impl WireSchema for ThreadResult {
    fn schema() -> Value {
        object(vec![required::<Thread>("thread")])
    }
}

impl WireSchema for ThreadResumeParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required_nullable::<Cursor>("cursor"),
        ])
    }
}

impl WireSchema for ThreadReadParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required_nullable::<ItemId>("from"),
            required::<Limit<PAGE_MAX_ITEMS>>("limit"),
        ])
    }
}

impl WireSchema for ThreadReadResult {
    fn schema() -> Value {
        object(vec![
            required::<Thread>("thread"),
            required::<BoundedVec<Item, PAGE_MAX_ITEMS>>("items"),
            required_nullable::<ItemId>("next"),
        ])
    }
}

impl WireSchema for ItemPageParams {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("item"),
            required::<u64>("offset"),
            required::<super::method::ByteLimit>("limit"),
        ])
    }
}

impl WireSchema for ItemPageResult {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("item"),
            required::<u64>("offset"),
            required::<Content>("text"),
            required_nullable::<u64>("next_offset"),
        ])
    }
}

impl WireSchema for TurnStartParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Revision>("expected_revision"),
            required::<Generation>("expected_generation"),
            required::<Content>("text"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

impl WireSchema for TurnResult {
    fn schema() -> Value {
        object(vec![required::<Turn>("turn")])
    }
}

impl WireSchema for TurnSteerParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required::<Generation>("expected_generation"),
            required::<Content>("text"),
        ])
    }
}

impl WireSchema for TurnInterruptParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required::<Generation>("expected_generation"),
        ])
    }
}

impl WireSchema for SubscribeParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required_nullable::<Cursor>("after"),
        ])
    }
}

impl WireSchema for SubscribeResult {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required::<Cursor>("cursor"),
            required::<u32>("replayed"),
        ])
    }
}

impl WireSchema for Event {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Cursor>("cursor"),
            required::<Generation>("generation"),
            required::<ThreadId>("thread"),
            required::<EventPayload>("payload"),
        ])
    }
}

impl WireSchema for EventPayload {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("thread_updated", object(vec![required::<Thread>("thread")])),
                ("turn_started", object(vec![required::<Turn>("turn")])),
                ("item_started", object(vec![required::<Item>("item")])),
                (
                    "item_delta",
                    object(vec![
                        required::<ItemId>("item"),
                        required::<u64>("seq"),
                        required::<Content>("text"),
                    ]),
                ),
                ("item_checkpoint", object(vec![required::<Item>("item")])),
                ("item_completed", object(vec![required::<Item>("item")])),
                (
                    "request_opened",
                    object(vec![required::<ServerRequest>("request")]),
                ),
                (
                    "request_closed",
                    object(vec![required::<Withdrawal>("withdrawal")]),
                ),
                ("turn_completed", object(vec![required::<Turn>("turn")])),
                ("resync", object(vec![required::<Name>("reason")])),
            ],
        )
    }
}

// Frames.

/// A request is one strict object per method, so the schema, like the
/// decoder, refuses a `method` that differs from its parameters' method and
/// a server request whose payload is of another kind.
impl WireSchema for Request {
    fn schema() -> Value {
        let options: Vec<Value> = MethodName::ALL
            .iter()
            .filter_map(|method| {
                let params = params_schema(*method)?;
                Some(object(vec![
                    required::<JsonRpcTag>("jsonrpc"),
                    required::<u64>("id"),
                    required_schema("method", json!({ "const": method.wire() })),
                    required_schema(
                        "params",
                        tagged("method", "body", vec![(method.wire(), params)]),
                    ),
                ]))
            })
            .collect();
        json!({ "oneOf": options })
    }
}

impl WireSchema for Response {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required::<u64>("id"),
            required::<ResultBody>("result"),
        ])
    }
}

impl WireSchema for ErrorResponse {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required_nullable::<u64>("id"),
            required::<RpcError>("error"),
        ])
    }
}

impl WireSchema for RpcError {
    fn schema() -> Value {
        object(vec![
            required::<i64>("code"),
            required::<ShortText>("message"),
            required_nullable::<ErrorData>("data"),
        ])
    }
}

impl WireSchema for ErrorData {
    fn schema() -> Value {
        object(vec![
            required::<Name>("reason"),
            required_nullable::<Generation>("generation"),
            required_nullable::<Revision>("revision"),
        ])
    }
}

/// A notification's method is always `event`.
impl WireSchema for Notification {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required_schema("method", json!({ "const": MethodName::Event.wire() })),
            required::<Event>("params"),
        ])
    }
}
