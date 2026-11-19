//! The `hv.work-unresolved/1` schema export: the JSON Schema of the body,
//! built with the shared helpers and exported to
//! `crates/hv-contracts/schema/work-unresolved/` (bless with
//! `HV_SCHEMA_BLESS=1` or `HV_SCHEMA_OUT=<dir>` in a managed job, never by
//! hand; `tests/work_unresolved.rs` regenerates and compares the export).
//!
//! The schema states the shape, the closed words and the bounds, and the
//! `schema` member as the constant [`SCHEMA_ID`](super::SCHEMA_ID). It also
//! states the table: a `oneOf` holds one alternative for each cause, with
//! the reason, the kind, `retry_helps` and the act of that cause's row as
//! constants, so a body that disagrees with the table matches no
//! alternative. Each alternative also states, as a pattern, which targets
//! the reference of `inspect` may have under that cause. Every alternative
//! is written from [`UnresolvedCause::row`](super::UnresolvedCause::row),
//! the one table.
//!
//! Two rules stay with the decoder only: `inspect.reference` names the
//! session of `reference`, and the grammar of the ids in a reference.

use serde_json::{Value, json};

use super::{
    ActOwed, CauseRow, REFERENCE_MAX_BYTES, REFERENCE_MIN_BYTES, SCHEMA_ID, TargetKind,
    UnresolvedCause, UnresolvedKind, UnresolvedReason, WorkUnresolved, cause_rows,
};
use crate::ident::Name;
use crate::model::WireEnum;
use crate::schema::{
    ALPHABET_TOKEN, WireDocument, WireSchema, document, enum_schema, object, optional_schema,
    required, required_schema,
};

/// The export's folder under `schema/`, and under `HV_SCHEMA_OUT`.
pub const EXPORT_DIR: &str = "work-unresolved";

/// The shape of a typed reference: a session, then at most one part. The
/// decoder checks the part's id; the pattern states the rest.
const REFERENCE_PATTERN: &str = "^session:rk_[0-9A-HJKMNP-TV-Z]{26}(/(operation|attempt):[^/]+)?$";

/// The shape of a registry ActionId.
const ACTION_ID_PATTERN: &str = "^(action|command|workflow)(\\.[a-z][a-z0-9_-]*)+$";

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

enum_schemas!(UnresolvedKind, UnresolvedReason, UnresolvedCause, ActOwed);

/// A typed reference.
fn reference() -> Value {
    json!({
        "type": "string",
        "minLength": REFERENCE_MIN_BYTES,
        "maxLength": REFERENCE_MAX_BYTES,
        "x-lanes-max-bytes": REFERENCE_MAX_BYTES,
        "x-lanes-alphabet": ALPHABET_TOKEN,
        "pattern": REFERENCE_PATTERN
    })
}

/// A registry ActionId: a short name with the registry's shape.
fn action_id() -> Value {
    let mut schema = Name::schema();
    schema["pattern"] = json!(ACTION_ID_PATTERN);
    schema
}

/// The `inspect` object: an ActionId and the reference it takes.
fn inspect() -> Value {
    object(vec![
        required_schema("action", action_id()),
        required_schema("reference", reference()),
    ])
}

/// One word of a closed set, as a constant.
fn constant<E: WireEnum>(word: E) -> Value {
    json!({ "type": "string", "const": word.wire() })
}

/// The pattern of an inspect reference that names one of `targets`: a
/// session, then the part of an allowed target, or no part when the
/// session alone is allowed.
fn inspect_reference_pattern(targets: &[TargetKind]) -> String {
    let parts: Vec<&str> = targets
        .iter()
        .filter(|target| **target != TargetKind::Session)
        .map(|target| target.wire())
        .collect();
    let alone = targets.contains(&TargetKind::Session);
    if parts.is_empty() {
        "^session:[^/]+$".to_owned()
    } else if alone {
        format!("^session:[^/]+(/({}):[^/]+)?$", parts.join("|"))
    } else {
        format!("^session:[^/]+/({}):[^/]+$", parts.join("|"))
    }
}

/// What one row of the table fixes: the alternative of its cause.
fn row_alternative(row: CauseRow) -> Value {
    json!({
        "properties": {
            "cause": constant(row.cause),
            "reason": constant(row.reason),
            "kind": constant(row.kind),
            "retry_helps": { "type": "boolean", "const": row.retry_helps },
            "act_owed": constant(row.act_owed),
            "inspect": {
                "properties": {
                    "reference": { "pattern": inspect_reference_pattern(row.inspect_targets) }
                }
            }
        },
        "required": ["cause"]
    })
}

impl WireSchema for WorkUnresolved {
    fn schema() -> Value {
        let mut schema = object(vec![
            required_schema("schema", json!({ "type": "string", "const": SCHEMA_ID })),
            required_schema("reference", reference()),
            required::<UnresolvedKind>("kind"),
            required::<UnresolvedReason>("reason"),
            required::<UnresolvedCause>("cause"),
            required::<ActOwed>("act_owed"),
            required_schema("inspect", inspect()),
            required::<bool>("retry_helps"),
            optional_schema("served_act", action_id()),
        ]);
        schema["oneOf"] = Value::Array(cause_rows().map(row_alternative).collect());
        schema
    }
}

impl WireDocument for WorkUnresolved {
    const NAME: &'static str = "work_unresolved";
    const TITLE: &'static str = "Unresolved work outcome (hv.work-unresolved/1)";
}

/// The one self-contained schema document of the body.
pub fn documents() -> Vec<(String, Value)> {
    vec![document::<WorkUnresolved>()]
}
