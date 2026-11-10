//! The model-facing JSON Schema of each native tool, and the check the
//! decoder runs with it (SPEC-TOOLS section 3.1).
//!
//! [`native_schema`] builds a tool's schema from the same [`NativeBounds`]
//! the decoder enforces, and [`Schema::check`] is the decoder's first step,
//! so the two cannot drift: `additionalProperties`, `required`, `minLength`,
//! `maxLength`, `maxItems`, `enum` and the integer range are read from one
//! value. The builder covers what the native tools need: objects, strings,
//! unsigned integers, booleans, arrays and word lists. The serialized
//! schema keeps the declared member order.
//!
//! [`top_level_keys`] lists the top-level member names of an argument text
//! (an MCP call's) without building a JSON tree.

use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};

use crate::model::WireEnum;
use crate::tools::native::{
    ArgumentError, ContextEditOp, MemoryKind, MemoryScope, NativeBounds, NativeTool, TodoState,
};
use crate::tools::reader::{Kind, Malformed, Reader};

/// A JSON Schema, as far as the native tools need one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Schema {
    /// An object with named members.
    Object(ObjectSchema),
    /// A string.
    String(StringSchema),
    /// An unsigned integer.
    Integer(IntegerSchema),
    /// `true` or `false`.
    Boolean,
    /// A list.
    Array(ArraySchema),
}

/// An object's members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSchema {
    /// The members, in declaration order.
    pub properties: Vec<Property>,
    /// Whether members outside `properties` are accepted. False for every
    /// native tool.
    pub additional_properties: bool,
}

/// One member of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Property {
    /// The member's name.
    pub name: String,
    /// Whether it must be present. An optional member may also be `null`.
    pub required: bool,
    /// What it means, for the model: a supplied text, never a literal.
    pub description: Option<String>,
    /// Its value's schema.
    pub schema: Schema,
}

/// A string's bounds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StringSchema {
    /// Whether the empty string is refused (`minLength: 1`).
    pub non_empty: bool,
    /// The most bytes (`maxLength`).
    pub max_length: Option<u64>,
    /// The words it must be one of (`enum`); empty when any text is
    /// accepted.
    pub one_of: Vec<String>,
}

/// An unsigned integer's bound. The minimum is always 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegerSchema {
    /// The largest value (`maximum`); `None` is the 64-bit bound, which
    /// the schema does not state.
    pub maximum: Option<u64>,
}

/// A list's items and bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArraySchema {
    /// Every item's schema.
    pub items: Box<Schema>,
    /// The most items (`maxItems`).
    pub max_items: Option<u64>,
}

/// The text is not one JSON object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a JSON object")]
pub struct NotAnObject;

/// The schema of `tool`'s arguments under `bounds`, without descriptions.
/// Member names and order are the argument struct's.
pub fn native_schema(tool: NativeTool, bounds: &NativeBounds) -> Schema {
    let path = || string(bounds.max_path_bytes);
    let pattern = || string(bounds.max_pattern_bytes);
    let short = || string(bounds.max_text_bytes);
    let properties = match tool {
        NativeTool::Read => vec![
            required("path", path()),
            optional("offset", unsigned()),
            optional("limit", unsigned()),
        ],
        NativeTool::Ls => vec![required("path", path()), optional("depth", count())],
        NativeTool::Glob => vec![required("pattern", pattern()), optional("path", path())],
        NativeTool::Grep => vec![
            required("pattern", pattern()),
            optional("path", path()),
            optional("glob", pattern()),
            optional("case_insensitive", flag()),
            optional("context", count()),
            optional("max_matches", count()),
        ],
        NativeTool::Edit => vec![
            required("path", path()),
            required("old", string(bounds.max_content_bytes)),
            required("new", text(bounds.max_content_bytes)),
            optional("replace_all", flag()),
        ],
        NativeTool::Write => vec![
            required("path", path()),
            required("content", text(bounds.max_content_bytes)),
        ],
        NativeTool::ApplyPatch => vec![required("patch", string(bounds.max_content_bytes))],
        NativeTool::Shell => vec![
            required("command", string(bounds.max_command_bytes)),
            optional("cwd", path()),
            optional("timeout_ms", unsigned()),
            optional("background", flag()),
            optional("description", text(bounds.max_text_bytes)),
        ],
        NativeTool::ShellPoll => vec![
            required("session", short()),
            optional("wait_ms", unsigned()),
        ],
        NativeTool::ShellInput => vec![
            required("session", short()),
            required("input", string(bounds.max_command_bytes)),
        ],
        NativeTool::ShellStop => vec![required("session", short())],
        NativeTool::WebFetch => vec![
            required("url", path()),
            optional("max_bytes", unsigned()),
            optional("prompt", text(bounds.max_text_bytes)),
        ],
        NativeTool::AskUser => vec![
            required("question", short()),
            optional("options", list(short(), bounds.max_options)),
            optional("free_text", flag()),
        ],
        NativeTool::Todo => vec![required(
            "items",
            list(
                object(vec![
                    required("id", short()),
                    required("text", short()),
                    required("state", word::<TodoState>()),
                ]),
                bounds.max_todo_items,
            ),
        )],
        NativeTool::ContextEdit => vec![
            required("target", short()),
            required("op", word::<ContextEditOp>()),
            optional("replacement", text(bounds.max_content_bytes)),
        ],
        NativeTool::MemoryWrite => vec![
            required("scope", word::<MemoryScope>()),
            required("kind", word::<MemoryKind>()),
            required("path", path()),
            required("content", string(bounds.max_content_bytes)),
            required("evidence", list(short(), bounds.max_list_items)),
            optional("validity", text(bounds.max_text_bytes)),
            optional("base_revision", unsigned()),
        ],
        NativeTool::SpawnAgent => vec![
            required("role", short()),
            required("task", string(bounds.max_content_bytes)),
            optional("model", short()),
            optional("engine", short()),
            optional("effort", short()),
            optional("budget_tokens", unsigned()),
            optional("isolation", short()),
            optional("consequence", short()),
            optional("task_class", short()),
        ],
        NativeTool::SendMessage => vec![
            required("agent", short()),
            required("text", string(bounds.max_content_bytes)),
        ],
        NativeTool::WaitAgent => vec![required("agent", short()), required("bound_ms", unsigned())],
        NativeTool::InterruptAgent => vec![required("agent", short())],
        NativeTool::ListAgents => vec![optional("include_finished", flag())],
    };
    object(properties)
}

fn object(properties: Vec<Property>) -> Schema {
    Schema::Object(ObjectSchema {
        properties,
        additional_properties: false,
    })
}

fn required(name: &str, schema: Schema) -> Property {
    Property {
        name: name.to_owned(),
        required: true,
        description: None,
        schema,
    }
}

fn optional(name: &str, schema: Schema) -> Property {
    Property {
        required: false,
        ..required(name, schema)
    }
}

/// A non-empty string of at most `max` bytes.
fn string(max: u64) -> Schema {
    Schema::String(StringSchema {
        non_empty: true,
        max_length: Some(max),
        one_of: Vec::new(),
    })
}

/// A string of at most `max` bytes that may be empty.
fn text(max: u64) -> Schema {
    Schema::String(StringSchema {
        non_empty: false,
        max_length: Some(max),
        one_of: Vec::new(),
    })
}

/// One of `E`'s wire words.
fn word<E: WireEnum>() -> Schema {
    Schema::String(StringSchema {
        non_empty: false,
        max_length: None,
        one_of: E::ALL
            .iter()
            .map(|variant| variant.wire().to_owned())
            .collect(),
    })
}

/// An unsigned 64-bit integer.
fn unsigned() -> Schema {
    Schema::Integer(IntegerSchema { maximum: None })
}

/// An unsigned 32-bit integer.
fn count() -> Schema {
    Schema::Integer(IntegerSchema {
        maximum: Some(u64::from(u32::MAX)),
    })
}

fn flag() -> Schema {
    Schema::Boolean
}

fn list(items: Schema, max: u32) -> Schema {
    Schema::Array(ArraySchema {
        items: Box::new(items),
        max_items: Some(u64::from(max)),
    })
}

/// The pointer of member `key` under `base` (RFC 6901 escapes).
fn pointer(base: &str, key: &str) -> String {
    format!("{base}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn not_json(_: Malformed) -> ArgumentError {
    ArgumentError::NotJson
}

fn wrong_type(at: &str) -> ArgumentError {
    ArgumentError::WrongType {
        field: at.to_owned(),
    }
}

impl Schema {
    /// The schema as compact JSON text: what `ToolSpec.input_schema`
    /// carries to the model.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("a schema serializes")
    }

    /// The member `name` of an object schema.
    pub fn property(&self, name: &str) -> Option<&Property> {
        match self {
            Schema::Object(object) => object
                .properties
                .iter()
                .find(|property| property.name == name),
            _ => None,
        }
    }

    /// Give the member `name` of an object schema a description. False
    /// when the schema has no such member.
    pub fn describe(&mut self, name: &str, description: &str) -> bool {
        let Schema::Object(object) = self else {
            return false;
        };
        match object
            .properties
            .iter_mut()
            .find(|property| property.name == name)
        {
            Some(property) => {
                property.description = Some(description.to_owned());
                true
            }
            None => false,
        }
    }

    /// Check `text` against the schema: JSON, member names, required
    /// members, types, words, lengths, ranges and list bounds. The first
    /// fault is returned with its pointer.
    pub fn check(&self, text: &str) -> Result<(), ArgumentError> {
        let mut reader = Reader::new(text);
        self.check_value(&mut reader, "")?;
        if reader.at_end() {
            Ok(())
        } else {
            Err(ArgumentError::NotJson)
        }
    }

    fn check_value(&self, reader: &mut Reader<'_>, at: &str) -> Result<(), ArgumentError> {
        let kind = reader.peek_kind().map_err(not_json)?;
        match self {
            Schema::Object(object) if kind == Kind::Object => object.check_members(reader, at),
            Schema::String(string) if kind == Kind::String => {
                let value = reader.string().map_err(not_json)?;
                string.check_text(&value, at)
            }
            Schema::Integer(integer) if kind == Kind::Number => {
                let number = reader.number().map_err(not_json)?;
                integer.check_number(number, at)
            }
            Schema::Boolean if kind == Kind::Bool => {
                reader.literal().map_err(not_json)?;
                Ok(())
            }
            Schema::Array(array) if kind == Kind::Array => array.check_items(reader, at),
            _ => Err(wrong_type(at)),
        }
    }
}

impl ObjectSchema {
    fn check_members(&self, reader: &mut Reader<'_>, at: &str) -> Result<(), ArgumentError> {
        reader.expect(b'{').map_err(not_json)?;
        let mut seen: Vec<&str> = Vec::new();
        if !reader.eat(b'}') {
            loop {
                let key = reader.key().map_err(not_json)?;
                let here = pointer(at, &key);
                match self.properties.iter().find(|property| property.name == key) {
                    None if self.additional_properties => {
                        reader.skip_value().map_err(not_json)?;
                    }
                    None => return Err(ArgumentError::UnknownField { field: here }),
                    Some(property) => {
                        if seen.contains(&property.name.as_str()) {
                            return Err(ArgumentError::Duplicate { field: here });
                        }
                        seen.push(property.name.as_str());
                        if reader.peek_kind().map_err(not_json)? == Kind::Null {
                            if property.required {
                                return Err(wrong_type(&here));
                            }
                            reader.literal().map_err(not_json)?;
                        } else {
                            property.schema.check_value(reader, &here)?;
                        }
                    }
                }
                if !reader.eat(b',') {
                    reader.expect(b'}').map_err(not_json)?;
                    break;
                }
            }
        }
        match self
            .properties
            .iter()
            .find(|property| property.required && !seen.contains(&property.name.as_str()))
        {
            Some(missing) => Err(ArgumentError::Missing {
                field: pointer(at, &missing.name),
            }),
            None => Ok(()),
        }
    }
}

impl StringSchema {
    fn check_text(&self, value: &str, at: &str) -> Result<(), ArgumentError> {
        if !self.one_of.is_empty() && self.one_of.iter().all(|word| word.as_str() != value) {
            return Err(ArgumentError::NotOneOf {
                field: at.to_owned(),
            });
        }
        if self.non_empty && value.is_empty() {
            return Err(ArgumentError::Empty {
                field: at.to_owned(),
            });
        }
        let length = u64::try_from(value.len()).unwrap_or(u64::MAX);
        match self.max_length {
            Some(max) if length > max => Err(ArgumentError::TooLong {
                field: at.to_owned(),
                max_bytes: max,
            }),
            _ => Ok(()),
        }
    }
}

impl IntegerSchema {
    fn check_number(&self, number: &str, at: &str) -> Result<(), ArgumentError> {
        if number.starts_with('-') || number.contains(['.', 'e', 'E']) {
            return Err(wrong_type(at));
        }
        let maximum = self.maximum.unwrap_or(u64::MAX);
        match number.parse::<u64>() {
            Ok(value) if value <= maximum => Ok(()),
            _ => Err(ArgumentError::OutOfRange {
                field: at.to_owned(),
                max: maximum,
            }),
        }
    }
}

impl ArraySchema {
    fn check_items(&self, reader: &mut Reader<'_>, at: &str) -> Result<(), ArgumentError> {
        reader.expect(b'[').map_err(not_json)?;
        if reader.eat(b']') {
            return Ok(());
        }
        let mut index: u64 = 0;
        loop {
            if let Some(max) = self.max_items
                && index >= max
            {
                return Err(ArgumentError::OutOfRange {
                    field: at.to_owned(),
                    max,
                });
            }
            self.items
                .check_value(reader, &pointer(at, &index.to_string()))?;
            index += 1;
            if !reader.eat(b',') {
                reader.expect(b']').map_err(not_json)?;
                return Ok(());
            }
        }
    }
}

/// The top-level member names of `text`, in order, when it is one JSON
/// object (SPEC-TOOLS section 4.1 item 5). Values are skipped, not built.
pub fn top_level_keys(text: &str) -> Result<Vec<String>, NotAnObject> {
    let mut reader = Reader::new(text);
    if reader.peek_kind() != Ok(Kind::Object) {
        return Err(NotAnObject);
    }
    reader.expect(b'{').map_err(|_| NotAnObject)?;
    let mut keys = Vec::new();
    if !reader.eat(b'}') {
        loop {
            keys.push(reader.key().map_err(|_| NotAnObject)?);
            reader.skip_value().map_err(|_| NotAnObject)?;
            if !reader.eat(b',') {
                reader.expect(b'}').map_err(|_| NotAnObject)?;
                break;
            }
        }
    }
    if reader.at_end() {
        Ok(keys)
    } else {
        Err(NotAnObject)
    }
}

impl Serialize for Schema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Described {
            schema: self,
            description: None,
        }
        .serialize(serializer)
    }
}

/// A schema with the description of the member it belongs to.
struct Described<'a> {
    schema: &'a Schema,
    description: Option<&'a str>,
}

impl Serialize for Described<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        let kind = match self.schema {
            Schema::Object(_) => "object",
            Schema::String(_) => "string",
            Schema::Integer(_) => "integer",
            Schema::Boolean => "boolean",
            Schema::Array(_) => "array",
        };
        map.serialize_entry("type", kind)?;
        if let Some(description) = self.description {
            map.serialize_entry("description", description)?;
        }
        match self.schema {
            Schema::Object(object) => {
                map.serialize_entry("properties", &Properties(&object.properties))?;
                let required: Vec<&str> = object
                    .properties
                    .iter()
                    .filter(|property| property.required)
                    .map(|property| property.name.as_str())
                    .collect();
                if !required.is_empty() {
                    map.serialize_entry("required", &required)?;
                }
                map.serialize_entry("additionalProperties", &object.additional_properties)?;
            }
            Schema::String(string) => {
                if string.non_empty {
                    map.serialize_entry("minLength", &1_u64)?;
                }
                if let Some(max) = string.max_length {
                    map.serialize_entry("maxLength", &max)?;
                }
                if !string.one_of.is_empty() {
                    map.serialize_entry("enum", &string.one_of)?;
                }
            }
            Schema::Integer(integer) => {
                map.serialize_entry("minimum", &0_u64)?;
                if let Some(max) = integer.maximum {
                    map.serialize_entry("maximum", &max)?;
                }
            }
            Schema::Boolean => {}
            Schema::Array(array) => {
                map.serialize_entry("items", array.items.as_ref())?;
                if let Some(max) = array.max_items {
                    map.serialize_entry("maxItems", &max)?;
                }
            }
        }
        map.end()
    }
}

/// An object's members as a JSON object, in declaration order.
struct Properties<'a>(&'a [Property]);

impl Serialize for Properties<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for property in self.0 {
            map.serialize_entry(
                &property.name,
                &Described {
                    schema: &property.schema,
                    description: property.description.as_deref(),
                },
            )?;
        }
        map.end()
    }
}
