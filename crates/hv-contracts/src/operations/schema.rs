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
    MAX_DOCUMENT_BYTES, MAX_READINGS, MAX_ROWS, Partial, Reading, ReadingsDocument, SCHEMA,
    SCOPE_MAX, Scope, Standing, StateValue, TEXT_MAX, TableValue, Unit,
};
use crate::ident::{BoundedVec, Label, Text, Token};
use crate::schema::{
    WireDocument, WireSchema, enum_schema, object, optional, optional_schema, required,
    required_schema,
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
            optional::<Label>("word"),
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

impl WireSchema for Unit {
    fn schema() -> Value {
        let words: Vec<&str> = Unit::ALL.iter().map(|unit| unit.as_str()).collect();
        json!({ "type": "string", "enum": words })
    }
}

impl WireSchema for Standing {
    fn schema() -> Value {
        enum_schema::<Standing>()
    }
}

impl WireSchema for Partial {
    fn schema() -> Value {
        object(vec![
            required::<u64>("counted"),
            required_schema(
                "uncounted",
                json!({ "type": "integer", "minimum": 1, "maximum": u32::MAX }),
            ),
        ])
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
        // A unit and a standing are written only beside a figure or a
        // partial, so each is its own branch: a figure (with or without its
        // unit and standing), a state or a table (neither), absent (neither),
        // or absent not_measured with its partial (its unit required).
        let with = |member: &'static str, schema: Value, unit: bool| {
            let mut members = vec![
                required::<ItemId>("id"),
                optional::<Scope>("scope"),
                required_schema(member, schema),
                optional::<u64>("stale_age_ms"),
                optional_schema("needs_person", json!({ "type": "boolean", "const": true })),
                optional::<u64>("observed_at_unix_ms"),
                optional::<Label>("title"),
            ];
            if unit {
                members.push(optional::<Unit>("unit"));
                members.push(optional::<Standing>("standing"));
            }
            object(members)
        };
        let mut partial = object(vec![
            required::<ItemId>("id"),
            optional::<Scope>("scope"),
            required_schema(
                "absent",
                object(vec![
                    required_schema("code", json!({ "type": "string", "const": "not_measured" })),
                    optional::<Text<TEXT_MAX>>("word"),
                ]),
            ),
            optional::<u64>("stale_age_ms"),
            optional_schema("needs_person", json!({ "type": "boolean", "const": true })),
            optional::<u64>("observed_at_unix_ms"),
            optional::<Label>("title"),
            required::<Unit>("unit"),
            optional_schema(
                "standing",
                json!({ "type": "string", "const": "measurement" }),
            ),
            required::<Partial>("partial"),
        ]);
        partial["description"] = json!(
            "A sum that cannot be stated whole: its counted part and how many parts were not counted, never a figure."
        );
        json!({
            "oneOf": [
                with("value", <i64 as WireSchema>::schema(), true),
                with(
                    "value",
                    json!({
                        "oneOf": [
                            <StateValue as WireSchema>::schema(),
                            <TableValue as WireSchema>::schema(),
                        ]
                    }),
                    false,
                ),
                with("absent", <Absent as WireSchema>::schema(), false),
                partial,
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
