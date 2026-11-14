//! The JSON Schema document for `hypervibe.workspace-enrollment/1`, built
//! with the shared helpers and exported to
//! `crates/hv-contracts/schema/workspace/` (bless with `HV_SCHEMA_BLESS=1`
//! or `HV_SCHEMA_OUT=<dir>` in a managed job, never by hand).

use serde_json::{Map, Value};

use super::{
    AgentsMd, AgentsMdKind, DirtyInputs, EnrollmentSchema, HeadState, RecipeRef,
    WORKSPACE_ENROLLMENT_SCHEMA, WorkspaceEnrollment,
};
use crate::ident::{Digest, Id, Label, Name, OperationId, ShortText};
use crate::ports::checkout::GitObjectId;
use crate::schema::{
    WireDocument, WireSchema, enum_schema, object, required, required_nullable, required_schema,
};

/// The exported file's name.
pub const FILE_NAME: &str = "workspace_enrollment.schema.json";

fn const_value(value: &str) -> Value {
    let mut schema = Map::new();
    schema.insert("const".to_owned(), Value::String(value.to_owned()));
    Value::Object(schema)
}

fn string_const(value: &str) -> Value {
    let mut schema = Map::new();
    schema.insert("type".to_owned(), Value::String("string".to_owned()));
    schema.insert("const".to_owned(), Value::String(value.to_owned()));
    Value::Object(schema)
}

impl WireSchema for EnrollmentSchema {
    fn schema() -> Value {
        string_const(WORKSPACE_ENROLLMENT_SCHEMA)
    }
}

impl WireSchema for HeadState {
    fn schema() -> Value {
        let variants = vec![
            object(vec![
                required_schema("state", const_value("branch")),
                required::<Label>("branch"),
                required::<GitObjectId>("commit"),
            ]),
            object(vec![
                required_schema("state", const_value("detached")),
                required::<GitObjectId>("commit"),
            ]),
            object(vec![
                required_schema("state", const_value("unborn")),
                required::<Label>("branch"),
            ]),
        ];
        let mut schema = Map::new();
        schema.insert("oneOf".to_owned(), Value::Array(variants));
        Value::Object(schema)
    }
}

impl WireSchema for AgentsMdKind {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for AgentsMd {
    fn schema() -> Value {
        object(vec![
            required::<AgentsMdKind>("kind"),
            required::<Digest>("digest"),
        ])
    }
}

impl WireSchema for DirtyInputs {
    fn schema() -> Value {
        object(vec![required::<u32>("count"), required::<Digest>("digest")])
    }
}

impl WireSchema for RecipeRef {
    fn schema() -> Value {
        object(vec![
            required::<Id>("id"),
            required::<Name>("version"),
            required::<Digest>("digest"),
        ])
    }
}

impl WireSchema for WorkspaceEnrollment {
    fn schema() -> Value {
        object(vec![
            required::<EnrollmentSchema>("schema"),
            required::<Id>("workspace_id"),
            required_nullable::<Id>("installation_id"),
            required::<OperationId>("operation_id"),
            required::<Id>("receipt_id"),
            required::<ShortText>("root"),
            required::<HeadState>("head"),
            required::<DirtyInputs>("dirty"),
            required_nullable::<AgentsMd>("agents_md"),
            required_nullable::<RecipeRef>("recipe"),
            required::<u64>("observed_unix_ms"),
        ])
    }
}

impl WireDocument for WorkspaceEnrollment {
    const NAME: &'static str = "workspace_enrollment";
    const TITLE: &'static str = "Workspace enrollment (hypervibe.workspace-enrollment/1)";
}

/// The exported document.
pub fn document() -> Value {
    crate::schema::document::<WorkspaceEnrollment>().1
}
