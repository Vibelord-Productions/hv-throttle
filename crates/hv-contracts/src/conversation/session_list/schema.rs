//! The `hv.session-list/1` schema export: the JSON Schema of the request and
//! of the answer document, built with the shared helpers and exported to
//! `crates/hv-contracts/schema/session-list/` (bless with `HV_SCHEMA_BLESS=1`
//! or `HV_SCHEMA_OUT=<dir>` in a managed job, never by hand;
//! `tests/session_list.rs` regenerates and compares the export).
//!
//! The schema states the shape, the closed words and the bounds, as serde
//! decodes them. The rules that span members
//! ([`SessionListRule`](super::SessionListRule)) are refused by
//! [`SessionListDocument::validate`], never by the schema; the one exception
//! is an open attention's count, whose minimum of 1 the schema states.

use serde_json::{Value, json};

use super::{
    Attention, CustomNameText, DeniedReason, LastTurn, Live, OpenTurn, OpenTurnState, ROWS_MAX,
    RoleWord, RowsView, SCHEMA_ID, SESSION_ID_BYTES, SchemaWord, SessionCounts, SessionGroup,
    SessionListAnswer, SessionListCursor, SessionListDenied, SessionListDocument, SessionListPage,
    SessionListRequest, SessionListRevision, SessionListRow, SessionListUnchanged, SubjectLine,
    ThreadRef, Title, TitleFilter, TurnEnd, TurnRef, UnreadableReason, WorkspaceRoot,
};
use crate::conversation::index::DecisionKind;
use crate::ident::{BoundedVec, Limit};
use crate::ports::work::CommissionId;
use crate::schema::{
    ALPHABET_TOKEN, WireDocument, WireSchema, document, enum_schema, object, optional, required,
    required_nullable, required_schema, tagged,
};

/// The export's folder under `schema/`, and under `HV_SCHEMA_OUT`.
pub const EXPORT_DIR: &str = "session-list";

/// A time in Unix milliseconds: any `u64`.
fn unix_ms() -> Value {
    let mut schema = u64::schema();
    schema["maximum"] = json!(u64::MAX);
    schema
}

/// A native session id: `rk_` and 26 Crockford base32 characters. The
/// decoder checks the grammar; the pattern states it.
fn session_id() -> Value {
    json!({
        "type": "string",
        "minLength": SESSION_ID_BYTES,
        "maxLength": SESSION_ID_BYTES,
        "x-lanes-max-bytes": SESSION_ID_BYTES,
        "x-lanes-alphabet": ALPHABET_TOKEN,
        "pattern": "^rk_[0-9A-HJKMNP-TV-Z]{26}$"
    })
}

macro_rules! enum_schemas {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl WireSchema for $ty {
                fn schema() -> Value {
                    enum_schema::<Self>()
                }
            }
        )+
    };
}

enum_schemas!(
    RowsView,
    SessionGroup,
    Live,
    OpenTurnState,
    TurnEnd,
    UnreadableReason,
    DeniedReason,
);

impl WireSchema for SchemaWord {
    fn schema() -> Value {
        json!({ "type": "string", "const": SCHEMA_ID })
    }
}

impl WireSchema for SessionListRequest {
    fn schema() -> Value {
        object(vec![
            optional::<RowsView>("rows"),
            optional::<SessionGroup>("group"),
            optional::<RoleWord>("role"),
            optional::<SessionListCursor>("after"),
            optional::<Limit<ROWS_MAX>>("limit"),
            optional::<bool>("include_archived"),
            optional::<TitleFilter>("title_contains"),
            optional::<SessionListRevision>("if_revision"),
        ])
    }
}

impl WireSchema for OpenTurn {
    fn schema() -> Value {
        object(vec![
            required::<TurnRef>("id"),
            required::<OpenTurnState>("state"),
        ])
    }
}

impl WireSchema for LastTurn {
    fn schema() -> Value {
        object(vec![
            required_schema("ended_at_unix_ms", unix_ms()),
            required::<TurnEnd>("end"),
        ])
    }
}

impl WireSchema for Attention {
    fn schema() -> Value {
        json!({
            "oneOf": [
                object(vec![required_schema("state", json!({ "const": "none" }))]),
                object(vec![
                    required_schema("state", json!({ "const": "open" })),
                    required_schema("kind", enum_schema::<DecisionKind>()),
                    required_schema(
                        "count",
                        json!({ "type": "integer", "minimum": 1, "maximum": u32::MAX }),
                    ),
                    required_schema("oldest_opened_at_unix_ms", unix_ms()),
                    optional::<SubjectLine>("subject"),
                ]),
            ]
        })
    }
}

/// A row whose journal was read: `readable` is `yes`.
fn readable_row() -> Value {
    object(vec![
        required_schema("readable", json!({ "const": "yes" })),
        required_schema("session", session_id()),
        required_nullable::<ThreadRef>("thread"),
        optional::<Title>("title"),
        optional::<CustomNameText>("name"),
        required_schema("created_at_unix_ms", unix_ms()),
        required_schema("last_activity_unix_ms", unix_ms()),
        required_schema(
            "archived_at_unix_ms",
            json!({ "oneOf": [unix_ms(), { "type": "null" }] }),
        ),
        required::<Live>("live"),
        required_nullable::<OpenTurn>("turn"),
        required_nullable::<LastTurn>("last_turn"),
        required::<Attention>("attention"),
        required_nullable::<RoleWord>("role"),
        optional::<u32>("other_threads"),
        optional::<CommissionId>("commission"),
        optional::<WorkspaceRoot>("workspace_root"),
    ])
}

/// A row whose journal could not be read: `readable` is `no`.
fn unreadable_row() -> Value {
    object(vec![
        required_schema("readable", json!({ "const": "no" })),
        required_schema("session", session_id()),
        required::<UnreadableReason>("reason"),
        required_schema("file_modified_at_unix_ms", unix_ms()),
        required::<Live>("live"),
    ])
}

impl WireSchema for SessionListRow {
    fn schema() -> Value {
        json!({ "oneOf": [readable_row(), unreadable_row()] })
    }
}

impl WireSchema for SessionCounts {
    fn schema() -> Value {
        object(vec![
            required::<u32>("needs_you"),
            required::<u32>("working"),
            required::<u32>("ended"),
            required::<u32>("total"),
        ])
    }
}

impl WireSchema for SessionListPage {
    fn schema() -> Value {
        object(vec![
            required::<SessionListRevision>("revision"),
            required::<bool>("complete"),
            optional::<u32>("unread"),
            required::<SessionCounts>("counts"),
            required::<BoundedVec<SessionListRow, ROWS_MAX>>("rows"),
            optional::<SessionListCursor>("next"),
        ])
    }
}

impl WireSchema for SessionListUnchanged {
    fn schema() -> Value {
        object(vec![required::<SessionListRevision>("revision")])
    }
}

impl WireSchema for SessionListDenied {
    fn schema() -> Value {
        object(vec![required::<DeniedReason>("reason")])
    }
}

impl WireSchema for SessionListAnswer {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("page", SessionListPage::schema()),
                ("unchanged", SessionListUnchanged::schema()),
                ("denied", SessionListDenied::schema()),
            ],
        )
    }
}

impl WireSchema for SessionListDocument {
    fn schema() -> Value {
        object(vec![
            required::<SchemaWord>("schema"),
            required_schema("observed_at_unix_ms", unix_ms()),
            required::<SessionListAnswer>("answer"),
        ])
    }
}

impl WireDocument for SessionListRequest {
    const NAME: &'static str = "session_list_request";
    const TITLE: &'static str = "Session list request (hv.session-list/1)";
}

impl WireDocument for SessionListDocument {
    const NAME: &'static str = "session_list";
    const TITLE: &'static str = "Session list answer (hv.session-list/1)";
}

/// The two self-contained schema documents, in export order: the request,
/// then the answer.
pub fn documents() -> Vec<(String, Value)> {
    vec![
        document::<SessionListRequest>(),
        document::<SessionListDocument>(),
    ]
}
