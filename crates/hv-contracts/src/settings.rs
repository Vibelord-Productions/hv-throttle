//! The settings descriptor model: one registry of every behavioural value.
//!
//! Decision R10 gives Hypervibe one descriptor model and one writer. Each
//! setting is a registry key with a default, a range, a unit, its legal
//! scopes, its merge rule and its owner. Lanes preferences (PV-10) and the
//! Rocket! knob table (RKT-CF-1) converge here, and `hv-control::profile`
//! is the only writer of profile values (HVT-DUP-02). The rule that every
//! behavioural value is a registry key comes from Rocket!: documentation
//! writes a setting as `key = default` ([`SettingDescriptor::doc_line`]).
//!
//! # Scopes and fallback
//!
//! `docs/operations/setup-and-profiles.md` sets the fallback order: product,
//! then organization, then account, then a permitted device override.
//! Workspace presentation uses its own namespace. A descriptor names the
//! scopes where a value of its key may be stored ([`Scope`]); a value at any
//! other scope is refused. Resolving the effective value across scopes is
//! the profile writer's job, not this module's.
//!
//! # Merge
//!
//! A whole value replaces the value below it unless its collection defines a
//! deterministic merge. The only collection merge here is [`Merge::SetUnion`],
//! for the set types [`ValueType::IdSet`] and [`ValueType::RecordSet`], where
//! order carries no meaning. [`Merge`] is the fallback across scopes; merging
//! two concurrent edits of one value is the profile writer's, and the set
//! types tell it which values are sets.
//!
//! # Values
//!
//! A value is carried as JSON ([`serde_json::Value`]) and validated against
//! its descriptor's [`ValueType`]. A `null` value means "unset" and is legal
//! only for a descriptor marked `nullable`; the consumer then applies the
//! fallback its summary names.
//!
//! # Truth label
//!
//! Implemented and tested as pure types. No store, transport or client uses
//! it yet. The Lanes presentation registry in this crate's test fixtures
//! pins the shape of the Lanes shared set; the Rocket! knob table imports
//! when the rocket slice imports (HV-ROCKET-22).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The schema id of a [`RegistryDocument`].
pub const REGISTRY_SCHEMA: &str = "hypervibe.settings-registry/1";

/// The most segments a key may have.
pub const KEY_MAX_SEGMENTS: usize = 8;
/// The most characters one key segment may have.
pub const KEY_SEGMENT_MAX_CHARS: usize = 48;
/// The most characters a whole key may have.
pub const KEY_MAX_CHARS: usize = 160;
/// The most characters a summary may have.
pub const SUMMARY_MAX_CHARS: usize = 240;
/// The most characters one choice value may have.
pub const CHOICE_MAX_CHARS: usize = 64;
/// The largest item bound an id collection may declare.
pub const ID_COLLECTION_MAX_ITEMS: u32 = 4096;
/// The largest per-id character bound an id collection may declare.
pub const ID_MAX_CHARS: u32 = 256;
/// The largest character bound a text value may declare.
pub const TEXT_MAX_CHARS: u32 = 4096;
/// The largest byte bound a structured value may declare.
pub const STRUCTURED_MAX_BYTES: u32 = 1 << 20;

/// A registry key: two to [`KEY_MAX_SEGMENTS`] dot-separated segments, each
/// a lowercase ASCII letter followed by lowercase letters, digits or `_`.
/// The first segment is the owner's namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SettingKey(String);

impl SettingKey {
    /// Parse a key, refusing any spelling outside the key grammar.
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        if text.chars().count() > KEY_MAX_CHARS {
            return Err(KeyError::TooLong);
        }
        let segments: Vec<&str> = text.split('.').collect();
        if segments.len() < 2 {
            return Err(KeyError::TooFewSegments);
        }
        if segments.len() > KEY_MAX_SEGMENTS {
            return Err(KeyError::TooManySegments);
        }
        for segment in &segments {
            if !is_segment(segment) {
                return Err(KeyError::BadSegment((*segment).to_owned()));
            }
        }
        Ok(Self(text.to_owned()))
    }

    /// The key as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The first segment: the namespace of the owner that registers the key.
    pub fn namespace(&self) -> &str {
        self.0.split('.').next().unwrap_or_default()
    }
}

impl fmt::Display for SettingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SettingKey {
    type Error = KeyError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<SettingKey> for String {
    fn from(key: SettingKey) -> Self {
        key.0
    }
}

/// One segment of a key, or an owner name: `[a-z][a-z0-9_]*`, at most
/// [`KEY_SEGMENT_MAX_CHARS`] characters.
fn is_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    matches!(chars.next(), Some('a'..='z'))
        && segment.len() <= KEY_SEGMENT_MAX_CHARS
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

/// Why a key spelling is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// More than [`KEY_MAX_CHARS`] characters.
    TooLong,
    /// Fewer than two segments.
    TooFewSegments,
    /// More than [`KEY_MAX_SEGMENTS`] segments.
    TooManySegments,
    /// A segment outside `[a-z][a-z0-9_]*` or longer than
    /// [`KEY_SEGMENT_MAX_CHARS`].
    BadSegment(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "a key has at most {KEY_MAX_CHARS} characters"),
            Self::TooFewSegments => f.write_str("a key has at least two segments"),
            Self::TooManySegments => write!(f, "a key has at most {KEY_MAX_SEGMENTS} segments"),
            Self::BadSegment(segment) => write!(
                f,
                "segment {segment:?} is not [a-z][a-z0-9_]* of at most {KEY_SEGMENT_MAX_CHARS} characters"
            ),
        }
    }
}

impl std::error::Error for KeyError {}

/// Where a value of a key may be stored, in fallback order from the widest
/// to the narrowest: product, organization, account, device. `Workspace` is
/// the separate namespace of workspace presentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// The product default shipped in a release.
    Product,
    /// An organization's value for its members.
    Organization,
    /// One account's (principal's) value, shared by its devices.
    Account,
    /// One workspace's presentation value.
    Workspace,
    /// One device's value. It never leaves the device.
    Device,
}

/// How a value combines with the value below it in the fallback order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Merge {
    /// The whole value replaces the value below it.
    Replace,
    /// Set union; legal only for the set types [`ValueType::IdSet`] and
    /// [`ValueType::RecordSet`].
    SetUnion,
}

/// The unit of a numeric value. Only [`ValueType::Integer`] may carry a unit
/// other than [`Unit::None`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    /// No unit.
    None,
    /// A count of items.
    Count,
    /// Bytes.
    Bytes,
    /// Milliseconds.
    Milliseconds,
    /// Seconds.
    Seconds,
    /// Terminal columns.
    Columns,
    /// Percent, 0 to 100 unless the range says otherwise.
    Percent,
    /// Model tokens.
    Tokens,
}

/// The type and the range of a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueType {
    /// `true` or `false`.
    Bool,
    /// A signed integer in `min..=max`.
    Integer {
        /// The smallest legal value.
        min: i64,
        /// The largest legal value.
        max: i64,
    },
    /// Text of at most `max_chars` characters, without control characters.
    Text {
        /// The character bound.
        max_chars: u32,
    },
    /// One of the listed values.
    Choice {
        /// The legal values, unique.
        values: Vec<String>,
    },
    /// A set of ids: order carries no meaning, duplicates are refused.
    IdSet {
        /// The item bound.
        max_items: u32,
        /// The per-id character bound.
        max_id_chars: u32,
    },
    /// An ordered list of distinct ids.
    IdList {
        /// The item bound.
        max_items: u32,
        /// The per-id character bound.
        max_id_chars: u32,
    },
    /// A set of JSON objects whose member shape the named schema owns.
    /// Order carries no meaning; a member repeated byte for byte in compact
    /// JSON is refused, and the owning schema may refuse more.
    RecordSet {
        /// The owning member schema id, `name/version`.
        schema: String,
        /// The item bound.
        max_items: u32,
        /// The byte bound of the compact JSON encoding of the whole set.
        max_bytes: u32,
    },
    /// A JSON value whose shape the named schema owns; this module checks
    /// only that it is present and that its compact encoding fits.
    Structured {
        /// The owning schema id, `name/version`.
        schema: String,
        /// The byte bound of the compact JSON encoding.
        max_bytes: u32,
    },
}

/// One registry entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingDescriptor {
    /// The key.
    pub key: SettingKey,
    /// The owning component. It equals the key's namespace.
    pub owner: String,
    /// One line that says what the value controls and, for a nullable key,
    /// what applies while it is unset.
    pub summary: String,
    /// The type and range.
    #[serde(rename = "type")]
    pub value_type: ValueType,
    /// The unit.
    pub unit: Unit,
    /// The default. `null` only when `nullable`.
    pub default: Value,
    /// Whether `null` (unset) is a legal value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nullable: bool,
    /// The scopes where a value may be stored; not empty, no repeats.
    pub scopes: Vec<Scope>,
    /// How a value combines with the value below it.
    pub merge: Merge,
}

impl SettingDescriptor {
    /// The documentation spelling, `key = default`, with the default in
    /// compact JSON.
    pub fn doc_line(&self) -> String {
        format!("{} = {}", self.key, self.default)
    }

    /// Whether a value of this key may be stored at `scope`.
    pub fn allows(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    /// Check `value` against the type and range. `null` passes only for a
    /// nullable descriptor.
    pub fn check_value(&self, value: &Value) -> Result<(), ValueError> {
        if value.is_null() {
            return if self.nullable {
                Ok(())
            } else {
                Err(ValueError::Unset)
            };
        }
        check_typed(&self.value_type, value)
    }

    fn check(&self) -> Result<(), DescriptorError> {
        if self.owner != self.key.namespace() {
            return Err(DescriptorError::OwnerNamespace {
                owner: self.owner.clone(),
                namespace: self.key.namespace().to_owned(),
            });
        }
        let summary = self.summary.trim();
        if summary.is_empty()
            || self.summary.chars().count() > SUMMARY_MAX_CHARS
            || self.summary.chars().any(char::is_control)
        {
            return Err(DescriptorError::Summary);
        }
        if self.scopes.is_empty() {
            return Err(DescriptorError::NoScope);
        }
        let mut seen = BTreeSet::new();
        for scope in &self.scopes {
            if !seen.insert(*scope) {
                return Err(DescriptorError::RepeatedScope(*scope));
            }
        }
        check_type(&self.value_type)?;
        if self.unit != Unit::None && !matches!(self.value_type, ValueType::Integer { .. }) {
            return Err(DescriptorError::UnitOnNonInteger);
        }
        if self.merge == Merge::SetUnion
            && !matches!(
                self.value_type,
                ValueType::IdSet { .. } | ValueType::RecordSet { .. }
            )
        {
            return Err(DescriptorError::SetUnionOnNonSet);
        }
        self.check_value(&self.default)
            .map_err(DescriptorError::Default)
    }
}

/// Check that a type's declared bounds are coherent.
fn check_type(value_type: &ValueType) -> Result<(), DescriptorError> {
    match value_type {
        ValueType::Bool => Ok(()),
        ValueType::Integer { min, max } => {
            if min > max {
                Err(DescriptorError::Range("min is greater than max".into()))
            } else {
                Ok(())
            }
        }
        ValueType::Text { max_chars } => bound("max_chars", *max_chars, TEXT_MAX_CHARS),
        ValueType::Choice { values } => {
            if values.is_empty() {
                return Err(DescriptorError::Range(
                    "a choice lists at least one value".into(),
                ));
            }
            let mut seen = BTreeSet::new();
            for value in values {
                if value.is_empty()
                    || value.chars().count() > CHOICE_MAX_CHARS
                    || value.chars().any(char::is_control)
                {
                    return Err(DescriptorError::Range(format!(
                        "choice value {value:?} is empty, longer than {CHOICE_MAX_CHARS} characters or has a control character"
                    )));
                }
                if !seen.insert(value.as_str()) {
                    return Err(DescriptorError::Range(format!(
                        "choice value {value:?} is listed twice"
                    )));
                }
            }
            Ok(())
        }
        ValueType::IdSet {
            max_items,
            max_id_chars,
        }
        | ValueType::IdList {
            max_items,
            max_id_chars,
        } => {
            bound("max_items", *max_items, ID_COLLECTION_MAX_ITEMS)?;
            bound("max_id_chars", *max_id_chars, ID_MAX_CHARS)
        }
        ValueType::RecordSet {
            schema,
            max_items,
            max_bytes,
        } => {
            schema_id(schema)?;
            bound("max_items", *max_items, ID_COLLECTION_MAX_ITEMS)?;
            bound("max_bytes", *max_bytes, STRUCTURED_MAX_BYTES)
        }
        ValueType::Structured { schema, max_bytes } => {
            schema_id(schema)?;
            bound("max_bytes", *max_bytes, STRUCTURED_MAX_BYTES)
        }
    }
}

fn schema_id(schema: &str) -> Result<(), DescriptorError> {
    if is_schema_id(schema) {
        Ok(())
    } else {
        Err(DescriptorError::Range(format!(
            "schema {schema:?} is not name/version"
        )))
    }
}

fn bound(name: &str, value: u32, ceiling: u32) -> Result<(), DescriptorError> {
    if value == 0 || value > ceiling {
        Err(DescriptorError::Range(format!(
            "{name} {value} is outside 1..={ceiling}"
        )))
    } else {
        Ok(())
    }
}

/// A schema id: a dotted name of lowercase letters, digits, `-` and `_`,
/// then `/` and a version number, such as `lanes.resume-reference/1`.
fn is_schema_id(schema: &str) -> bool {
    let Some((name, version)) = schema.split_once('/') else {
        return false;
    };
    !name.is_empty()
        && name.len() <= KEY_MAX_CHARS
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '-' | '_'))
        && !version.is_empty()
        && version.len() <= 9
        && version.chars().all(|c| c.is_ascii_digit())
}

/// Check a present (non-null) value against a type.
fn check_typed(value_type: &ValueType, value: &Value) -> Result<(), ValueError> {
    match value_type {
        ValueType::Bool => value
            .as_bool()
            .map(|_| ())
            .ok_or(ValueError::WrongType("a boolean")),
        ValueType::Integer { min, max } => {
            let n = value.as_i64().ok_or(ValueError::WrongType("an integer"))?;
            if (*min..=*max).contains(&n) {
                Ok(())
            } else {
                Err(ValueError::OutOfRange(format!(
                    "{n} is outside {min}..={max}"
                )))
            }
        }
        ValueType::Text { max_chars } => {
            let text = value.as_str().ok_or(ValueError::WrongType("a string"))?;
            if text.chars().count() > *max_chars as usize {
                Err(ValueError::OutOfRange(format!(
                    "the text is longer than {max_chars} characters"
                )))
            } else if text.chars().any(char::is_control) {
                Err(ValueError::OutOfRange(
                    "the text has a control character".into(),
                ))
            } else {
                Ok(())
            }
        }
        ValueType::Choice { values } => {
            let text = value.as_str().ok_or(ValueError::WrongType("a string"))?;
            if values.iter().any(|v| v == text) {
                Ok(())
            } else {
                Err(ValueError::OutOfRange(format!(
                    "{text:?} is not a listed choice"
                )))
            }
        }
        ValueType::IdSet {
            max_items,
            max_id_chars,
        }
        | ValueType::IdList {
            max_items,
            max_id_chars,
        } => {
            let items = value
                .as_array()
                .ok_or(ValueError::WrongType("an array of ids"))?;
            if items.len() > *max_items as usize {
                return Err(ValueError::OutOfRange(format!(
                    "{} items exceed the bound of {max_items}",
                    items.len()
                )));
            }
            let mut seen = BTreeSet::new();
            for item in items {
                let id = item
                    .as_str()
                    .ok_or(ValueError::WrongType("an array of ids"))?;
                if id.is_empty()
                    || id.chars().count() > *max_id_chars as usize
                    || id.chars().any(char::is_control)
                {
                    return Err(ValueError::OutOfRange(format!(
                        "id {id:?} is empty, longer than {max_id_chars} characters or has a control character"
                    )));
                }
                if !seen.insert(id) {
                    return Err(ValueError::OutOfRange(format!("id {id:?} appears twice")));
                }
            }
            Ok(())
        }
        ValueType::RecordSet {
            max_items,
            max_bytes,
            ..
        } => {
            let items = value
                .as_array()
                .ok_or(ValueError::WrongType("an array of objects"))?;
            if items.len() > *max_items as usize {
                return Err(ValueError::OutOfRange(format!(
                    "{} items exceed the bound of {max_items}",
                    items.len()
                )));
            }
            let mut seen = BTreeSet::new();
            for item in items {
                if !item.is_object() {
                    return Err(ValueError::WrongType("an array of objects"));
                }
                if !seen.insert(compact(item)?) {
                    return Err(ValueError::OutOfRange("a member appears twice".into()));
                }
            }
            fits(value, *max_bytes)
        }
        ValueType::Structured { max_bytes, .. } => fits(value, *max_bytes),
    }
}

fn compact(value: &Value) -> Result<Vec<u8>, ValueError> {
    serde_json::to_vec(value).map_err(|_| ValueError::WrongType("a JSON value"))
}

fn fits(value: &Value, max_bytes: u32) -> Result<(), ValueError> {
    let encoded = compact(value)?.len();
    if encoded > max_bytes as usize {
        Err(ValueError::OutOfRange(format!(
            "{encoded} bytes exceed the bound of {max_bytes}"
        )))
    } else {
        Ok(())
    }
}

/// Why a value is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueError {
    /// `null` for a key that is not nullable.
    Unset,
    /// The JSON kind does not match the type; the text names the kind wanted.
    WrongType(&'static str),
    /// The value is outside the declared range.
    OutOfRange(String),
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset => f.write_str("the key is not nullable, so it cannot be unset"),
            Self::WrongType(wanted) => write!(f, "the value must be {wanted}"),
            Self::OutOfRange(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ValueError {}

/// Why one descriptor is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// The owner differs from the key's namespace.
    OwnerNamespace {
        /// The declared owner.
        owner: String,
        /// The key's first segment.
        namespace: String,
    },
    /// The summary is empty, too long or has a control character.
    Summary,
    /// No scope is listed.
    NoScope,
    /// A scope is listed twice.
    RepeatedScope(Scope),
    /// The declared bounds are incoherent.
    Range(String),
    /// A unit on a type other than an integer.
    UnitOnNonInteger,
    /// `set_union` on a type that is not a set.
    SetUnionOnNonSet,
    /// The default fails its own type or range.
    Default(ValueError),
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerNamespace { owner, namespace } => write!(
                f,
                "owner {owner:?} differs from the key namespace {namespace:?}"
            ),
            Self::Summary => write!(
                f,
                "the summary must be one line of 1 to {SUMMARY_MAX_CHARS} characters"
            ),
            Self::NoScope => f.write_str("at least one scope is required"),
            Self::RepeatedScope(scope) => write!(f, "scope {scope:?} is listed twice"),
            Self::Range(why) => write!(f, "range: {why}"),
            Self::UnitOnNonInteger => f.write_str("only an integer may carry a unit"),
            Self::SetUnionOnNonSet => f.write_str("set_union merge needs id_set or record_set"),
            Self::Default(why) => write!(f, "default: {why}"),
        }
    }
}

impl std::error::Error for DescriptorError {}

/// Why a registry document is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The schema id differs from [`REGISTRY_SCHEMA`].
    Schema(String),
    /// A key is registered twice.
    DuplicateKey(SettingKey),
    /// One descriptor is refused.
    Descriptor {
        /// The descriptor's key.
        key: SettingKey,
        /// Why.
        error: DescriptorError,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(schema) => write!(f, "schema {schema:?} is not {REGISTRY_SCHEMA}"),
            Self::DuplicateKey(key) => write!(f, "{key} is registered twice"),
            Self::Descriptor { key, error } => write!(f, "{key}: {error}"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// Why a value at a scope is refused by a registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingError {
    /// The key is not registered.
    UnknownKey(String),
    /// The key may not be stored at this scope.
    Scope {
        /// The key.
        key: SettingKey,
        /// The refused scope.
        scope: Scope,
    },
    /// The value fails the descriptor.
    Value {
        /// The key.
        key: SettingKey,
        /// Why.
        error: ValueError,
    },
}

impl fmt::Display for SettingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey(key) => write!(f, "{key} is not a registered setting"),
            Self::Scope { key, scope } => write!(f, "{key} may not be stored at scope {scope:?}"),
            Self::Value { key, error } => write!(f, "{key}: {error}"),
        }
    }
}

impl std::error::Error for SettingError {}

/// The serialized form of a registry: a schema id and its descriptors.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryDocument {
    /// [`REGISTRY_SCHEMA`].
    pub schema: String,
    /// The descriptors, in any order.
    pub settings: Vec<SettingDescriptor>,
}

/// A validated set of descriptors, ordered by key.
#[derive(Clone, Debug, PartialEq)]
pub struct Registry {
    descriptors: BTreeMap<SettingKey, SettingDescriptor>,
}

impl Registry {
    /// Validate a document: its schema, every descriptor, and unique keys.
    pub fn from_document(document: RegistryDocument) -> Result<Self, RegistryError> {
        if document.schema != REGISTRY_SCHEMA {
            return Err(RegistryError::Schema(document.schema));
        }
        let mut descriptors = BTreeMap::new();
        for descriptor in document.settings {
            descriptor
                .check()
                .map_err(|error| RegistryError::Descriptor {
                    key: descriptor.key.clone(),
                    error,
                })?;
            if descriptors.contains_key(&descriptor.key) {
                return Err(RegistryError::DuplicateKey(descriptor.key));
            }
            descriptors.insert(descriptor.key.clone(), descriptor);
        }
        Ok(Self { descriptors })
    }

    /// Parse and validate a JSON document.
    pub fn from_json(text: &str) -> Result<Self, RegistryLoadError> {
        let document: RegistryDocument =
            serde_json::from_str(text).map_err(|e| RegistryLoadError::Json(e.to_string()))?;
        Self::from_document(document).map_err(RegistryLoadError::Registry)
    }

    /// Join registries from several owners. The result is validated as one
    /// registry, so a key registered by two of them is refused.
    pub fn join(parts: impl IntoIterator<Item = Registry>) -> Result<Self, RegistryError> {
        let mut descriptors = BTreeMap::new();
        for part in parts {
            for (key, descriptor) in part.descriptors {
                if descriptors.contains_key(&key) {
                    return Err(RegistryError::DuplicateKey(key));
                }
                descriptors.insert(key, descriptor);
            }
        }
        Ok(Self { descriptors })
    }

    /// The document form, descriptors ordered by key.
    pub fn to_document(&self) -> RegistryDocument {
        RegistryDocument {
            schema: REGISTRY_SCHEMA.to_owned(),
            settings: self.descriptors.values().cloned().collect(),
        }
    }

    /// The descriptor of `key`, if registered.
    pub fn get(&self, key: &str) -> Option<&SettingDescriptor> {
        let key = SettingKey::parse(key).ok()?;
        self.descriptors.get(&key)
    }

    /// Every descriptor, ordered by key.
    pub fn iter(&self) -> impl Iterator<Item = &SettingDescriptor> {
        self.descriptors.values()
    }

    /// The number of registered keys.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// Whether no key is registered.
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    /// Check that `value` may be stored for `key` at `scope`.
    pub fn check(&self, key: &str, scope: Scope, value: &Value) -> Result<(), SettingError> {
        let descriptor = self
            .get(key)
            .ok_or_else(|| SettingError::UnknownKey(key.to_owned()))?;
        if !descriptor.allows(scope) {
            return Err(SettingError::Scope {
                key: descriptor.key.clone(),
                scope,
            });
        }
        descriptor
            .check_value(value)
            .map_err(|error| SettingError::Value {
                key: descriptor.key.clone(),
                error,
            })
    }

    /// The documentation lines, `key = default`, ordered by key.
    pub fn doc_lines(&self) -> Vec<String> {
        self.iter().map(SettingDescriptor::doc_line).collect()
    }
}

/// Why a JSON registry fails to load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryLoadError {
    /// The text is not a registry document.
    Json(String),
    /// The document is refused.
    Registry(RegistryError),
}

impl fmt::Display for RegistryLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(why) => write!(f, "not a registry document: {why}"),
            Self::Registry(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RegistryLoadError {}
