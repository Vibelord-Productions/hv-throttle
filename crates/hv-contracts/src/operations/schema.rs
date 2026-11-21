//! The JSON Schema document for `hypervibe.operations-readings/1`, built
//! with the crate's shared helpers and exported to
//! `crates/hv-contracts/schema/operations/` (bless with `HV_SCHEMA_BLESS=1`
//! or `HV_SCHEMA_OUT=<dir>` in a managed job, never by hand). A browser's
//! reader of the form is generated from this export, not written by hand.
//!
//! The form leaves an empty member out rather than writing `null`, as the
//! design system's `OperationsReading` does, so its optional members are
//! optional here ("absence does not imply null"). Exactly one of `value` and
//! `absent` is two strict objects under `oneOf`.

use serde_json::{Value, json};

use super::{
    Absent, AbsentCode, CELL_TEXT_MAX, Cell, CellAbsent, ItemId, KEY_MAX, MAX_CELLS,
    MAX_DOCUMENT_BYTES, MAX_READINGS, MAX_ROWS, Reading, ReadingsDocument, SCHEMA, SCOPE_MAX,
    Scope, StateValue, TEXT_MAX, TableValue, Value as ReadingValue,
};
use crate::ident::{BoundedVec, Text, Token};
use crate::schema::{
    WireDocument, WireSchema, object, optional, optional_schema, required, required_schema,
};

/// The exported file's name.
pub const FILE_NAME: &str = "operations_readings.schema.json";

impl WireSchema for AbsentCode {
    fn schema() -> Value {
        let words: Vec<Value> = AbsentCode::ALL
            .iter()
            .map(|code| serde_json::to_value(code).unwrap_or(Value::Null))
            .collect();
        json!({ "type": "string", "enum": words })
    }
}

impl WireSchema for Absent {
    fn schema() -> Value {
        object(vec![
            required::<AbsentCode>("code"),
            optional::<Text<TEXT_MAX>>("word"),
        ])
    }
}

impl WireSchema for CellAbsent {
    fn schema() -> Value {
        object(vec![required::<AbsentCode>("absent")])
    }
}

impl WireSchema for Cell {
    fn schema() -> Value {
        json!({
            "oneOf": [
                <i64 as WireSchema>::schema(),
                <Text<CELL_TEXT_MAX> as WireSchema>::schema(),
                <CellAbsent as WireSchema>::schema(),
            ]
        })
    }
}

impl WireSchema for StateValue {
    fn schema() -> Value {
        object(vec![
            required::<Token<KEY_MAX>>("key"),
            optional::<Text<TEXT_MAX>>("reason"),
            optional::<u64>("since_unix_ms"),
        ])
    }
}

impl WireSchema for TableValue {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<BoundedVec<Cell, MAX_CELLS>, MAX_ROWS>>("rows"),
            optional::<bool>("more"),
        ])
    }
}

impl WireSchema for ReadingValue {
    fn schema() -> Value {
        json!({
            "oneOf": [
                <i64 as WireSchema>::schema(),
                <StateValue as WireSchema>::schema(),
                <TableValue as WireSchema>::schema(),
            ]
        })
    }
}

impl WireSchema for Scope {
    fn schema() -> Value {
        object(vec![
            optional::<Text<SCOPE_MAX>>("node"),
            optional::<Text<SCOPE_MAX>>("workspace"),
            optional::<Token<SCOPE_MAX>>("conversation"),
        ])
    }
}

impl WireSchema for Reading {
    fn schema() -> Value {
        let with = |member: &'static str, schema: Value| {
            object(vec![
                required::<ItemId>("id"),
                optional::<Scope>("scope"),
                required_schema(member, schema),
                optional::<u64>("stale_age_ms"),
                optional_schema("needs_person", json!({ "type": "boolean", "const": true })),
                optional::<u64>("observed_at_unix_ms"),
            ])
        };
        json!({
            "oneOf": [
                with("value", <ReadingValue as WireSchema>::schema()),
                with("absent", <Absent as WireSchema>::schema()),
            ]
        })
    }
}

impl WireSchema for ReadingsDocument {
    fn schema() -> Value {
        let mut schema = object(vec![
            required_schema("schema", json!({ "type": "string", "const": SCHEMA })),
            required::<u64>("read_at_unix_ms"),
            required::<BoundedVec<Reading, MAX_READINGS>>("readings"),
        ]);
        schema["description"] = json!(format!(
            "At most {MAX_DOCUMENT_BYTES} bytes as encoded; a reader refuses a longer document before it parses it."
        ));
        schema
    }
}

impl WireDocument for ReadingsDocument {
    const NAME: &'static str = "operations_readings";
    const TITLE: &'static str = "Operations readings (hypervibe.operations-readings/1)";
}

/// The exported document.
pub fn document() -> Value {
    crate::schema::document::<ReadingsDocument>().1
}
