//! JSON Schema for `hypervibe.projection-facts/1`.
//!
//! Every object is strict. The present-only members (`stale_after_ms`, a
//! coverage's and an action's `reason`, `performable_by`) are optional and
//! never `null`. The decoder also checks what this subset cannot say: a
//! reason exactly where a fact is not whole, `performable_by` only on
//! `not_authorized`, unique action ids, positive times and bounds, and the
//! document byte bound.

use serde_json::{Value, json};

use super::{
    ActionStanding, Attestation, CoverageState, PROJECTION_ACTIONS_MAX, PROJECTION_FACTS_SCHEMA,
    ProjectionCoverage, ProjectionFacts, ProjectionReason, ProjectionSource,
};
use crate::ident::{BoundedVec, Id, Label, Name, Token};
use crate::model::WireEnum;
use crate::schema::{
    WireDocument, WireSchema, enum_schema, object, optional, optional_schema, required,
    required_schema,
};

/// The export directory under `schema/`.
pub const EXPORT_DIR: &str = "projection-facts";
/// The export's file name.
pub const FILE_NAME: &str = "projection_facts.schema.json";

fn bounded_enum<E: WireEnum>() -> Value {
    let max = E::ALL
        .iter()
        .map(|word| word.wire().len())
        .max()
        .expect("nonempty wire enum");
    let mut schema = Token::<1>::schema();
    schema["maxLength"] = json!(max);
    schema["x-lanes-max-bytes"] = json!(max);
    schema["enum"] = enum_schema::<E>()["enum"].clone();
    schema
}

fn positive() -> Value {
    json!({"type": "integer", "minimum": 1})
}

impl WireSchema for ProjectionReason {
    fn schema() -> Value {
        bounded_enum::<Self>()
    }
}

impl WireSchema for Attestation {
    fn schema() -> Value {
        bounded_enum::<Self>()
    }
}

impl WireSchema for CoverageState {
    fn schema() -> Value {
        bounded_enum::<Self>()
    }
}

impl WireSchema for ProjectionSource {
    fn schema() -> Value {
        object(vec![required::<Name>("owner"), required::<Id>("revision")])
    }
}

impl WireSchema for ProjectionCoverage {
    fn schema() -> Value {
        object(vec![
            required::<CoverageState>("state"),
            optional::<ProjectionReason>("reason"),
        ])
    }
}

impl WireSchema for ActionStanding {
    fn schema() -> Value {
        object(vec![
            required::<Name>("action"),
            required::<bool>("available"),
            optional::<ProjectionReason>("reason"),
            optional::<Label>("performable_by"),
        ])
    }
}

impl WireSchema for ProjectionFacts {
    fn schema() -> Value {
        let mut version = Token::<{ PROJECTION_FACTS_SCHEMA.len() }>::schema();
        version["const"] = json!(PROJECTION_FACTS_SCHEMA);
        object(vec![
            required_schema("schema", version),
            required::<ProjectionSource>("source"),
            required::<Attestation>("attestation"),
            required_schema("observed_at_unix_ms", positive()),
            optional_schema("stale_after_ms", positive()),
            required::<ProjectionCoverage>("coverage"),
            required::<BoundedVec<ActionStanding, PROJECTION_ACTIONS_MAX>>("actions"),
        ])
    }
}

impl WireDocument for ProjectionFacts {
    const NAME: &'static str = "projection_facts";
    const TITLE: &'static str = "Projection facts hypervibe.projection-facts/1";
}

/// The self-contained schema document, with dialect, file id, and title.
pub fn document() -> Value {
    crate::schema::document::<ProjectionFacts>().1
}
