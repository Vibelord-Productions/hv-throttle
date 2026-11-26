//! JSON Schema documents for the control command wire types.
//!
//! The export uses the same machinery as rocket.app, without its feature.
//! Setting values remain descriptor-defined JSON. A retained answer is
//! action-defined JSON and cannot be null when present.

use serde_json::{Value, json};

use super::{
    CONFIG_SHOW_SETTINGS_MAX, ConfigShowAnswer, ConfigShowArguments, ConfigShowSetting,
    NOT_USED_MAX, NotUsedLayer, NotUsedReason, OperationAuthority, OperationOutcome,
    OperationShowArguments, OperationStatus, StoredLayers,
};
use crate::ident::{BoundedVec, Id, Name, OperationId};
use crate::model::WireEnum;
use crate::relay_documents::{AppliesAt, AppliesTo};
use crate::schema::{
    WireDocument, WireSchema, document, enum_schema, nullable, object, optional, optional_schema,
    required, required_nullable, required_schema,
};
use crate::settings::{KEY_MAX_CHARS, Scope, SettingKey};

fn unsigned() -> Value {
    let mut schema = u64::schema();
    schema["maximum"] = json!(u64::MAX);
    schema
}

impl WireSchema for ConfigShowArguments {
    fn schema() -> Value {
        object(vec![optional_schema("workspace", nullable::<Id>())])
    }
}

impl WireSchema for SettingKey {
    fn schema() -> Value {
        json!({
            "type": "string", "minLength": 3, "maxLength": KEY_MAX_CHARS,
            "x-lanes-max-bytes": KEY_MAX_CHARS,
            "x-lanes-alphabet": crate::schema::ALPHABET_TOKEN,
            "description": "Registered setting key; the decoder checks segment and parameter grammar."
        })
    }
}

impl WireSchema for Scope {
    fn schema() -> Value {
        json!({"type": "string", "enum": Scope::ALL.map(Scope::as_str)})
    }
}

impl WireSchema for NotUsedReason {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for NotUsedLayer {
    fn schema() -> Value {
        object(vec![
            required::<Scope>("scope"),
            required::<NotUsedReason>("reason"),
        ])
    }
}

/// The relay document's `Applies`, as the configuration answer carries it.
fn applies() -> Value {
    object(vec![
        required_schema("to", enum_schema::<AppliesTo>()),
        required_schema("at", enum_schema::<AppliesAt>()),
    ])
}

impl WireSchema for ConfigShowSetting {
    fn schema() -> Value {
        object(vec![
            required::<SettingKey>("key"),
            required_schema("value", json!({})),
            required_nullable::<Scope>("scope"),
            required_schema("revision", unsigned()),
            optional_schema("applies", applies()),
            optional::<BoundedVec<NotUsedLayer, NOT_USED_MAX>>("not_used"),
        ])
    }
}

impl WireSchema for ConfigShowAnswer {
    fn schema() -> Value {
        object(vec![
            required_schema("revision", unsigned()),
            required_nullable::<Id>("workspace"),
            required::<StoredLayers>("stored_layers"),
            required::<BoundedVec<ConfigShowSetting, CONFIG_SHOW_SETTINGS_MAX>>("settings"),
        ])
    }
}

fn operation_id() -> Value {
    let mut schema = OperationId::schema();
    schema["pattern"] =
        json!("^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    schema
}

impl WireSchema for OperationShowArguments {
    fn schema() -> Value {
        object(vec![required_schema("operation_id", operation_id())])
    }
}

impl WireSchema for StoredLayers {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for OperationOutcome {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for OperationAuthority {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

fn replayed_answer() -> Value {
    json!({"type": ["object", "array", "string", "number", "boolean"]})
}

impl WireSchema for OperationStatus {
    fn schema() -> Value {
        let mut schema = object(vec![
            required_schema("operation_id", operation_id()),
            required::<OperationOutcome>("outcome"),
            optional::<Name>("code"),
            required::<OperationAuthority>("authority"),
            optional_schema("replayed_answer", replayed_answer()),
            optional_schema("receipt_window_ends_unix_ms", unsigned()),
        ]);
        schema["oneOf"] = Value::Array(
            OperationOutcome::ALL
                .iter()
                .map(|outcome| {
                    let mut fields = vec![
                        required_schema("operation_id", operation_id()),
                        required_schema("outcome", json!({"const": outcome.wire()})),
                        required::<OperationAuthority>("authority"),
                        optional_schema("receipt_window_ends_unix_ms", unsigned()),
                    ];
                    match outcome {
                        OperationOutcome::Refused => fields.push(required::<Name>("code")),
                        OperationOutcome::Applied => {
                            fields.push(optional_schema("replayed_answer", replayed_answer()))
                        }
                        OperationOutcome::NotApplied | OperationOutcome::Unknown => {}
                    }
                    object(fields)
                })
                .collect(),
        );
        schema
    }
}

macro_rules! control_document {
    ($ty:ty, $name:literal, $title:literal) => {
        impl WireDocument for $ty {
            const NAME: &'static str = $name;
            const TITLE: &'static str = $title;
        }
    };
}

control_document!(
    ConfigShowArguments,
    "config_show_arguments",
    "Control configuration show arguments"
);
control_document!(
    ConfigShowAnswer,
    "config_show_answer",
    "Control configuration show answer"
);
control_document!(
    OperationShowArguments,
    "operation_show_arguments",
    "Control operation show arguments"
);
control_document!(
    OperationStatus,
    "operation_status",
    "Control operation status"
);

/// The four self-contained schema documents, in export order.
pub fn documents() -> Vec<(String, Value)> {
    vec![
        document::<ConfigShowArguments>(),
        document::<ConfigShowAnswer>(),
        document::<OperationShowArguments>(),
        document::<OperationStatus>(),
    ]
}
