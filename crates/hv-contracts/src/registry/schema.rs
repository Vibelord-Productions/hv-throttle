//! JSON Schema export for `command.capability.projection.show`.

use serde_json::{Value, json};

use super::{
    CompletionKind, GenerationState, KindStanding, LastCheck, PACKAGE_KINDS_MAX,
    PROJECTION_ENTRIES_MAX, Projection, ProjectionEntry, ProjectionRequest, SKILL_ROLES_MAX, View,
};
use crate::effect::Exposure;
use crate::ident::{BoundedVec, Digest, Id, Name, ShortText};
use crate::package::PackageId;
use crate::schema::{WireDocument, WireSchema, document, object, required, required_schema};

fn unsigned() -> Value {
    json!({"type": "integer", "minimum": 0, "maximum": u64::MAX})
}

impl WireSchema for PackageId {
    fn schema() -> Value {
        let mut schema = Id::schema();
        schema["pattern"] = json!(r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$");
        schema
    }
}

impl WireSchema for GenerationState {
    fn schema() -> Value {
        json!({
            "type": "string",
            "enum": ["published_default", "run_adopted", "retired", "revoked"]
        })
    }
}

impl WireSchema for LastCheck {
    fn schema() -> Value {
        json!({
            "oneOf": [
                object(vec![required_schema("verdict", json!({"const": "not_checked"}))]),
                object(vec![
                    required_schema("verdict", json!({"const": "passed"})),
                    required_schema("at_unix_ms", unsigned()),
                ]),
                object(vec![
                    required_schema("verdict", json!({"const": "failed"})),
                    required_schema("at_unix_ms", unsigned()),
                    required::<Name>("reason"),
                ]),
            ]
        })
    }
}

impl WireSchema for KindStanding {
    fn schema() -> Value {
        object(vec![
            required::<Name>("kind"),
            required::<u32>("count"),
            required::<bool>("applied"),
        ])
    }
}

impl WireSchema for Exposure {
    fn schema() -> Value {
        json!({"type": "string", "enum": ["common", "advanced", "internal"]})
    }
}

impl WireSchema for CompletionKind {
    fn schema() -> Value {
        json!({"type": "string", "enum": ["package", "skill", "tool"]})
    }
}

impl WireSchema for View {
    fn schema() -> Value {
        json!({
            "oneOf": [
                object(vec![required_schema(
                    "skill_listing",
                    object(vec![required::<Name>("role")]),
                )]),
                {"const": "tool_listing"},
                {"const": "package_listing"},
                object(vec![required_schema(
                    "completion_names",
                    object(vec![required::<CompletionKind>("kind")]),
                )]),
            ]
        })
    }
}

impl WireSchema for ProjectionRequest {
    fn schema() -> Value {
        object(vec![required::<Id>("workspace"), required::<View>("view")])
    }
}

impl WireSchema for ProjectionEntry {
    fn schema() -> Value {
        let nullable_description = json!({
            "oneOf": [ShortText::schema(), {"type": "null"}]
        });
        let skill = object(vec![
            required_schema("kind", json!({"const": "skill"})),
            required::<Name>("id"),
            required::<BoundedVec<Name, SKILL_ROLES_MAX>>("roles"),
            required_schema("description", nullable_description.clone()),
            required::<bool>("description_on_request"),
        ]);
        let tool = object(vec![
            required_schema("kind", json!({"const": "tool"})),
            required::<Name>("action"),
            required_schema("description", nullable_description),
            required::<bool>("description_on_request"),
            required::<Exposure>("exposure"),
        ]);
        let package = object(vec![
            required_schema("kind", json!({"const": "package"})),
            required::<PackageId>("package"),
            required::<Name>("version"),
            required::<Digest>("manifest_digest"),
            required::<Digest>("artifact_digest"),
            required::<bool>("installed"),
            required::<bool>("enabled"),
            required::<bool>("authorized"),
            required::<GenerationState>("generation"),
            required::<bool>("blocked"),
            required::<LastCheck>("last_check"),
            required::<BoundedVec<KindStanding, PACKAGE_KINDS_MAX>>("contributions"),
        ]);
        let completion = object(vec![
            required_schema("kind", json!({"const": "completion"})),
            required::<Id>("name"),
        ]);
        json!({"oneOf": [skill, tool, package, completion]})
    }
}

impl WireSchema for Projection {
    fn schema() -> Value {
        object(vec![
            required_schema("revision", unsigned()),
            required::<Digest>("digest"),
            required::<BoundedVec<ProjectionEntry, PROJECTION_ENTRIES_MAX>>("entries"),
        ])
    }
}

impl WireDocument for ProjectionRequest {
    const NAME: &'static str = "capability_projection_show_request";
    const TITLE: &'static str = "Capability registry projection show request";
}

impl WireDocument for Projection {
    const NAME: &'static str = "capability_projection_show_reply";
    const TITLE: &'static str = "Capability registry projection show reply";
}

/// Export the request and reply schemas for the capability registry projection.
pub fn documents() -> Vec<(String, Value)> {
    vec![document::<ProjectionRequest>(), document::<Projection>()]
}
