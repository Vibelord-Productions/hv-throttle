//! Shared JSON Schema helpers for feature-free wire contracts.
//!
//! Protocol modules define their own documents with these helpers. The
//! Rocket! schema module re-exports the helpers at their original paths.

use serde_json::{Map, Value, json};

use crate::ident::{
    BoundedVec, DIGEST_BYTES, Digest, LABEL_MAX_BYTES, Limit, OPERATION_ID_BYTES, OperationId,
    PersonLabel, Text, Token,
};
use crate::model::WireEnum;
use crate::ports::checkout::GitObjectId;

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
    required: bool,
}

/// A required member of type `T`.
pub fn required<T: WireSchema>(name: &'static str) -> Field {
    Field {
        name,
        schema: T::schema(),
        required: true,
    }
}

/// A required member with an explicit schema.
pub fn required_schema(name: &'static str, schema: Value) -> Field {
    Field {
        name,
        schema,
        required: true,
    }
}

/// A required member of type `T` that may be `null`.
pub fn required_nullable<T: WireSchema>(name: &'static str) -> Field {
    required_schema(name, nullable::<T>())
}

/// `oneOf: [<T>, {"type": "null"}]`: a value of `T` or `null`.
pub fn nullable<T: WireSchema>() -> Value {
    json!({ "oneOf": [T::schema(), { "type": "null" }] })
}

/// An optional member with an explicit schema. Absence does not imply null.
pub fn optional_schema(name: &'static str, schema: Value) -> Field {
    Field {
        name,
        schema,
        required: false,
    }
}

/// An optional member of type `T`.
pub fn optional<T: WireSchema>(name: &'static str) -> Field {
    optional_schema(name, T::schema())
}

/// A strict object: unknown members refused.
pub fn object(fields: Vec<Field>) -> Value {
    let mut properties = Map::new();
    let mut names = Vec::new();
    for field in fields {
        if field.required {
            names.push(Value::from(field.name));
        }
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

impl<const MAX: usize> WireSchema for crate::ident::EncodedText<MAX> {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX,
            "x-lanes-max-bytes": MAX,
            "x-lanes-max-encoded-bytes": MAX,
            "x-lanes-alphabet": ALPHABET_TEXT
        })
    }
}

/// A person label's schema is a label's (`text`, at most
/// `LABEL_MAX_BYTES`): the wire shape does not change. The nine direction
/// controls it also refuses are the decoder's rule, named here in words.
impl WireSchema for PersonLabel {
    fn schema() -> Value {
        json!({
            "type": "string",
            "description": "A label a person names: the text alphabet without U+202A to U+202E and U+2066 to U+2069.",
            "minLength": 1,
            "maxLength": LABEL_MAX_BYTES,
            "x-lanes-max-bytes": LABEL_MAX_BYTES,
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

/// A Work commission id: a token of at most `ID_MAX_BYTES` bytes
/// (`CommissionId::new`), the wire form of the run id on the exec line.
impl WireSchema for crate::ports::work::CommissionId {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": crate::ident::ID_MAX_BYTES,
            "x-lanes-max-bytes": crate::ident::ID_MAX_BYTES,
            "x-lanes-alphabet": ALPHABET_TOKEN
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

/// A git object id ([`GitObjectId`]): 40 lowercase hex digits in a SHA-1
/// repository, 64 in a SHA-256 one. The lanes2 subset has no hex alphabet,
/// so the schema calls it a 40- to 64-byte token and the decoder checks the
/// form.
impl WireSchema for GitObjectId {
    fn schema() -> Value {
        json!({
            "type": "string",
            "minLength": 40,
            "maxLength": 64,
            "x-lanes-max-bytes": 64,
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
