//! The settings descriptor model: one registry of every behavioural value.
//!
//! Decision R10 gives Hypervibe one descriptor model and one writer. Each
//! setting is a registry key with a default, a range, a unit, its legal
//! scopes, its merge rules and its owner. Lanes preferences (PV-10) and the
//! Rocket! settings registry (RKT-CF-1) converge here, and
//! `hv-control::profile` is the only writer of profile values (HVT-DUP-02).
//! The rule that every behavioural value is a registry key comes from
//! Rocket!: documentation writes a setting as `key = default`
//! ([`SettingDescriptor::doc_line`]).
//!
//! # Scopes and chains
//!
//! [`Scope`] lists every layer from the widest to the narrowest: product,
//! organization, machine, account, plugin, workspace, repository, lane,
//! device, run, workflow and child. `docs/operations/setup-and-profiles.md`
//! sets the profile fallback order: product, then organization, then
//! account, then a permitted device override. Workspace and lane layers sit
//! between account and device. A machine layer holds one machine's value,
//! shared by every principal on it, for node-level processes such as the
//! Lanes host, `hv-node` and the Reactor client; it sits between
//! organization and account. Run, workflow and child are run-chain scopes
//! ([`Scope::chain`]): their values come from a run request and never enter
//! a stored profile layer. Repository, workflow, plugin and child are
//! narrow-only ([`Scope::is_narrow_only`]). A descriptor names the scopes
//! where a value of its key may be stored; a value at any other scope is
//! refused. Resolving the effective value across scopes is the profile
//! writer's job, not this module's.
//!
//! # Kinds
//!
//! A descriptor's [`Kind`] says how layers combine. A preference overrides
//! by layer. A ceiling, a floor and a restriction are bounds, and a bound
//! only tightens: the smallest ceiling, the largest floor and the narrowest
//! restriction by its `order` decide. A ceiling or floor is numeric; a
//! restriction is a choice. A descriptor also names the chain that resolves
//! it ([`Chain`]), when a change takes effect ([`Reload`]), whether loosening
//! it needs a separate human confirmation (`protected`, Rocket! RKT-CF-7)
//! and the requirement ids it serves.
//!
//! # Range status
//!
//! A range is qualified unless the descriptor says otherwise. A range still
//! to be qualified ([`RangeStatus::Pending`]) or owned by an external
//! contract ([`RangeStatus::External`]) never ships an invented default: its
//! key is nullable and its default is `null`.
//!
//! # Merge
//!
//! [`Merge`] is a preference's fallback across scopes. A whole value
//! replaces the value below it unless its collection defines a
//! deterministic merge. The only collection merge here is
//! [`Merge::SetUnion`], for the set types [`ValueType::IdSet`] and
//! [`ValueType::RecordSet`], where order carries no meaning.
//!
//! [`EditMerge`] is the rule for two concurrent edits of one value at one
//! layer, which the profile writer applies when it rebases a stale write: a
//! conflict (the default), three-way set algebra, a join under a
//! [`TieBreak`], or a per-member maximum. Each rule fits only some types,
//! and a descriptor that pairs a rule with another type is refused.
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
//! Implemented and tested as pure types. Its one consumer is the profile
//! writer, `hv-control::profile::settings`; no store, transport or client
//! uses it yet. The Lanes settings registry projection in this crate's test
//! fixtures, generated from `docs/contracts/lanes2/manifests/settings.json`,
//! pins the shape of the Lanes keys and their shared set. The Rocket! settings
//! registry imports as data when the rocket slice imports (HV-ROCKET-22):
//! the model carries its kinds, chains, reload points, range statuses,
//! protection and requirements, and [`Scope::from_import`] reads its scope
//! spellings. No importer exists yet.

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
/// The most characters an owner name may have.
pub const OWNER_MAX_CHARS: usize = 64;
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
/// The largest item bound an integer list may declare.
pub const INTEGER_LIST_MAX_ITEMS: u32 = 1024;
/// The largest magnitude a number bound may have: 2^53, below which every
/// integer has an exact `f64`.
pub const NUMBER_MAX_MAGNITUDE: f64 = 9_007_199_254_740_992.0;
/// The most requirement ids one descriptor may cite.
pub const REQUIREMENTS_MAX: usize = 32;
/// The most characters one requirement id may have.
pub const REQUIREMENT_MAX_CHARS: usize = 64;
/// The most fields a `fields` tie-break may name.
pub const TIE_BREAK_MAX_FIELDS: usize = 8;

/// A registry key: two to [`KEY_MAX_SEGMENTS`] dot-separated segments, each
/// a lowercase ASCII letter followed by lowercase letters, digits or `_`.
/// The first segment is a namespace; it need not name the owner.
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

    /// The first segment: the key's namespace.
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

/// An owner name: a lowercase ASCII letter, then lowercase letters, digits,
/// `_` or `-`, at most [`OWNER_MAX_CHARS`] characters.
fn is_owner(owner: &str) -> bool {
    let mut chars = owner.chars();
    matches!(chars.next(), Some('a'..='z'))
        && owner.len() <= OWNER_MAX_CHARS
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '-'))
}

/// One segment of a key: `[a-z][a-z0-9_]*`, at most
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

/// Where a value of a key may be stored, from the widest layer to the
/// narrowest; the declaration order is that order.
///
/// The profile chain runs product, organization, machine, account, plugin,
/// workspace, repository, lane and device. Run, workflow and child belong to
/// the run chain ([`Scope::chain`]): their values come from the run request
/// and resolve only into a pinned manifest, never into a profile layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The product default shipped in a release.
    Product,
    /// An organization's value for its members.
    Organization,
    /// One machine's value, shared by every principal on that machine and
    /// stored in the service against its inventory record (A34). The
    /// machine's administrator or Fleet under an operator grant writes it;
    /// node-level processes read it. Unlike a device value it is a service
    /// record, never device-local.
    Machine,
    /// One account's (principal's) value, shared by its devices.
    Account,
    /// One plugin's value. Narrow-only.
    Plugin,
    /// One workspace's value: workspace presentation, or a board's settings.
    Workspace,
    /// One repository's value. Narrow-only.
    Repository,
    /// One lane's value.
    Lane,
    /// One device's value. It never leaves the device.
    Device,
    /// One run's value, from the run request.
    Run,
    /// One workflow's value inside a run. Narrow-only.
    Workflow,
    /// One child run's value, such as a delegated agent's. Narrow-only.
    Child,
}

impl Scope {
    /// Every scope, from the widest to the narrowest.
    pub const ALL: [Scope; 12] = [
        Scope::Product,
        Scope::Organization,
        Scope::Machine,
        Scope::Account,
        Scope::Plugin,
        Scope::Workspace,
        Scope::Repository,
        Scope::Lane,
        Scope::Device,
        Scope::Run,
        Scope::Workflow,
        Scope::Child,
    ];

    /// The snake_case name, as serialized.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::Organization => "organization",
            Self::Machine => "machine",
            Self::Account => "account",
            Self::Plugin => "plugin",
            Self::Workspace => "workspace",
            Self::Repository => "repository",
            Self::Lane => "lane",
            Self::Device => "device",
            Self::Run => "run",
            Self::Workflow => "workflow",
            Self::Child => "child",
        }
    }

    /// The chain a layer of this scope belongs to: [`Chain::Run`] for run,
    /// workflow and child, [`Chain::Profile`] for every other scope.
    pub fn chain(self) -> Chain {
        match self {
            Self::Run | Self::Workflow | Self::Child => Chain::Run,
            _ => Chain::Profile,
        }
    }

    /// Whether a layer of this scope may only set preferences and tighten
    /// bounds: repository, workflow, plugin and child (Rocket!
    /// `rules.narrowing`).
    pub fn is_narrow_only(self) -> bool {
        matches!(
            self,
            Self::Repository | Self::Workflow | Self::Plugin | Self::Child
        )
    }

    /// Read a scope name from an imported registry. Rocket!'s spellings map
    /// `org` to organization, `user` to account and `board` to workspace;
    /// Lanes' `host` maps to machine. Every snake_case scope name reads as
    /// itself. `None` for any other spelling.
    pub fn from_import(name: &str) -> Option<Self> {
        match name {
            "org" => Some(Self::Organization),
            "host" => Some(Self::Machine),
            "user" => Some(Self::Account),
            "board" => Some(Self::Workspace),
            _ => Self::ALL.into_iter().find(|scope| scope.as_str() == name),
        }
    }
}

/// The chain that resolves a key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    /// The profile chain of stored layers, product to device.
    #[default]
    Profile,
    /// The run chain: the stored layers, then the run request's run,
    /// workflow and child values.
    Run,
}

/// How the layers of a key combine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A value that overrides by layer, under the descriptor's [`Merge`].
    #[default]
    Preference,
    /// An upper bound: the smallest value of any layer decides.
    Ceiling,
    /// A choice bound: the narrowest value by the descriptor's `order`
    /// decides.
    Restriction,
    /// A lower bound: the largest value of any layer decides.
    Floor,
}

/// When a changed value takes effect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reload {
    /// At once.
    #[default]
    Hot,
    /// When the consumer restarts.
    Restart,
    /// At the next stage boundary of a run.
    StageBoundary,
}

/// Whether a key's range is qualified.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RangeStatus {
    /// The range and default are qualified.
    #[default]
    Qualified,
    /// The range is still to be qualified; the key has no default yet.
    Pending {
        /// What qualifies it and when, such as `set at M2 from measurement`.
        evidence: String,
    },
    /// An external contract owns the value; the key has no shipped default.
    External {
        /// The owning contract.
        contract: String,
    },
}

impl RangeStatus {
    /// Whether the range is qualified.
    pub fn is_qualified(&self) -> bool {
        matches!(self, Self::Qualified)
    }
}

/// How two concurrent edits of one value at one layer combine when the
/// profile writer rebases a stale write.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum EditMerge {
    /// A value changed since the write's base needs a decision.
    #[default]
    Conflict,
    /// Three-way set algebra: the write's additions and removals against
    /// its base, applied to the current set. For id_set and record_set.
    SetAlgebra,
    /// The side that changed the value wins; when both did, the greater
    /// value under the tie-break wins. Never a conflict.
    Join {
        /// The order that decides between two changed values.
        tie_break: TieBreak,
    },
    /// Per member, keyed by `member_key`: two marks keep the larger
    /// `field`, a mark beats a removal. For record_set.
    KeyedMax {
        /// The member field that identifies a member.
        member_key: String,
        /// The member field whose larger value wins.
        field: String,
    },
}

/// The total order a [`EditMerge::Join`] uses to pick the greater of two
/// values. `null` (unset) orders below any value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum TieBreak {
    /// The choice listed later wins. For choice.
    DeclarationOrder,
    /// Arrays compare element-wise as strings; other values by their
    /// compact JSON. For any type.
    Lexicographic,
    /// `true` wins. For bool.
    TrueWins,
    /// The named fields, in order: numbers numerically, strings
    /// lexicographically. For structured and record_set; a record set
    /// compares its members element-wise.
    Fields {
        /// The fields, most significant first.
        fields: Vec<String>,
    },
}

/// How a preference combines with the value below it in the fallback order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Merge {
    /// The whole value replaces the value below it.
    Replace,
    /// Set union; legal only for the set types [`ValueType::IdSet`] and
    /// [`ValueType::RecordSet`].
    SetUnion,
}

/// The unit of a numeric value. Only a numeric type
/// ([`ValueType::is_numeric`]) may carry a unit other than [`Unit::None`].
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
    /// Days.
    Days,
    /// Hertz: times per second.
    Hertz,
    /// Text lines.
    Lines,
    /// Characters.
    Chars,
    /// Listed items, such as entries shown at once.
    Items,
    /// Terminal columns.
    Columns,
    /// Percent, 0 to 100 unless the range says otherwise.
    Percent,
    /// A fraction of a whole, 0 to 1 unless the range says otherwise.
    Fraction,
    /// Model tokens.
    Tokens,
    /// United States dollars.
    Usd,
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
    /// A JSON number, such as a fraction, in `min..=max`. Bounds and values
    /// compare as `f64`; bounds lie within [`NUMBER_MAX_MAGNITUDE`].
    Number {
        /// The smallest legal value.
        min: serde_json::Number,
        /// The largest legal value.
        max: serde_json::Number,
    },
    /// An ordered list of integers, each in `min..=max`; repeats are legal.
    IntegerList {
        /// The smallest legal element.
        min: i64,
        /// The largest legal element.
        max: i64,
        /// The item bound.
        max_items: u32,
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

impl ValueType {
    /// Whether the type is numeric: integer, number or integer_list. Only a
    /// numeric type carries a unit or is a ceiling or floor.
    pub fn is_numeric(&self) -> bool {
        matches!(
            self,
            Self::Integer { .. } | Self::Number { .. } | Self::IntegerList { .. }
        )
    }
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// One registry entry. Every field after `merge` has a default, which is
/// not serialized, so a descriptor written before those fields existed
/// reads and writes unchanged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingDescriptor {
    /// The key.
    pub key: SettingKey,
    /// The owning component, declared: `[a-z][a-z0-9_-]*`, at most
    /// [`OWNER_MAX_CHARS`] characters. It need not equal the key's namespace
    /// (Rocket! owners such as `rocket-client` own `tui.*`); keys stay unique
    /// across owners because a joined registry refuses a key registered twice.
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
    /// How a preference combines with the value below it.
    pub merge: Merge,
    /// How the layers combine: a preference, or a bound that only tightens.
    #[serde(default, skip_serializing_if = "is_default")]
    pub kind: Kind,
    /// The chain that resolves the key.
    #[serde(default, skip_serializing_if = "is_default")]
    pub chain: Chain,
    /// When a changed value takes effect.
    #[serde(default, skip_serializing_if = "is_default")]
    pub reload: Reload,
    /// Whether the range is qualified, still pending or owned elsewhere.
    #[serde(default, skip_serializing_if = "is_default")]
    pub range_status: RangeStatus,
    /// Whether loosening the value needs a separate explicit human
    /// confirmation (Rocket! RKT-CF-7).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protected: bool,
    /// For a restriction, its choice values from the narrowest to the
    /// widest; absent for every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<Vec<String>>,
    /// The requirement ids the key serves, such as `RKT-SF-1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<String>,
    /// How two concurrent edits of the value at one layer combine.
    #[serde(default, skip_serializing_if = "is_default")]
    pub edit_merge: EditMerge,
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

    /// The position of `value` in a restriction's `order`: 0 is the
    /// narrowest. `None` when the descriptor has no order or does not list
    /// the value.
    pub fn order_index(&self, value: &str) -> Option<usize> {
        self.order.as_ref()?.iter().position(|v| v == value)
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
        if !is_owner(&self.owner) {
            return Err(DescriptorError::Owner(self.owner.clone()));
        }
        if !is_line(&self.summary) {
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
        if self.unit != Unit::None && !self.value_type.is_numeric() {
            return Err(DescriptorError::UnitOnNonNumeric);
        }
        if self.merge == Merge::SetUnion
            && !matches!(
                self.value_type,
                ValueType::IdSet { .. } | ValueType::RecordSet { .. }
            )
        {
            return Err(DescriptorError::SetUnionOnNonSet);
        }
        self.check_kind()?;
        check_edit_merge(&self.edit_merge, &self.value_type)?;
        check_requirements(&self.requirements)?;
        match &self.range_status {
            RangeStatus::Qualified => {}
            RangeStatus::Pending { evidence: text } | RangeStatus::External { contract: text } => {
                if !is_line(text) {
                    return Err(DescriptorError::RangeStatusText);
                }
                if !self.nullable || !self.default.is_null() {
                    return Err(DescriptorError::UnqualifiedDefault);
                }
            }
        }
        self.check_value(&self.default)
            .map_err(DescriptorError::Default)
    }

    /// A bound fits its type: a ceiling or floor is numeric, a restriction
    /// is a choice whose `order` lists each value once. Only a restriction
    /// carries an order.
    fn check_kind(&self) -> Result<(), DescriptorError> {
        match self.kind {
            Kind::Preference => {}
            Kind::Ceiling | Kind::Floor => {
                if !self.value_type.is_numeric() {
                    return Err(DescriptorError::BoundOnNonNumeric);
                }
            }
            Kind::Restriction => {
                let (ValueType::Choice { values }, Some(order)) = (&self.value_type, &self.order)
                else {
                    return Err(DescriptorError::RestrictionOrder);
                };
                let listed: BTreeSet<&str> = order.iter().map(String::as_str).collect();
                let choices: BTreeSet<&str> = values.iter().map(String::as_str).collect();
                if order.len() != values.len() || listed != choices {
                    return Err(DescriptorError::RestrictionOrder);
                }
            }
        }
        if self.kind != Kind::Restriction && self.order.is_some() {
            return Err(DescriptorError::OrderWithoutRestriction);
        }
        Ok(())
    }
}

/// One line of 1 to [`SUMMARY_MAX_CHARS`] characters, not blank, without
/// control characters.
fn is_line(text: &str) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= SUMMARY_MAX_CHARS
        && !text.chars().any(char::is_control)
}

/// Check that an edit merge rule, and a join's tie-break, fit the type.
fn check_edit_merge(edit_merge: &EditMerge, value_type: &ValueType) -> Result<(), DescriptorError> {
    let refuse = |why: &str| Err(DescriptorError::EditMerge(why.to_owned()));
    let sets = matches!(
        value_type,
        ValueType::IdSet { .. } | ValueType::RecordSet { .. }
    );
    match edit_merge {
        EditMerge::Conflict => Ok(()),
        EditMerge::SetAlgebra if sets => Ok(()),
        EditMerge::SetAlgebra => refuse("set_algebra needs id_set or record_set"),
        EditMerge::KeyedMax { member_key, field } => {
            if !matches!(value_type, ValueType::RecordSet { .. }) {
                refuse("keyed_max needs record_set")
            } else if !is_segment(member_key) || !is_segment(field) {
                refuse("keyed_max names its member_key and field as [a-z][a-z0-9_]*")
            } else if member_key == field {
                refuse("keyed_max needs a field other than its member_key")
            } else {
                Ok(())
            }
        }
        EditMerge::Join { tie_break } => match tie_break {
            TieBreak::Lexicographic => Ok(()),
            TieBreak::DeclarationOrder if matches!(value_type, ValueType::Choice { .. }) => Ok(()),
            TieBreak::DeclarationOrder => refuse("the declaration_order tie-break needs choice"),
            TieBreak::TrueWins if *value_type == ValueType::Bool => Ok(()),
            TieBreak::TrueWins => refuse("the true_wins tie-break needs bool"),
            TieBreak::Fields { fields } => {
                if !matches!(
                    value_type,
                    ValueType::Structured { .. } | ValueType::RecordSet { .. }
                ) {
                    return refuse("the fields tie-break needs structured or record_set");
                }
                if fields.is_empty() || fields.len() > TIE_BREAK_MAX_FIELDS {
                    return Err(DescriptorError::EditMerge(format!(
                        "the fields tie-break names 1 to {TIE_BREAK_MAX_FIELDS} fields"
                    )));
                }
                let mut seen = BTreeSet::new();
                for field in fields {
                    if !is_segment(field) || !seen.insert(field.as_str()) {
                        return Err(DescriptorError::EditMerge(format!(
                            "tie-break field {field:?} is not [a-z][a-z0-9_]* or is named twice"
                        )));
                    }
                }
                Ok(())
            }
        },
    }
}

/// At most [`REQUIREMENTS_MAX`] distinct ids, each 1 to
/// [`REQUIREMENT_MAX_CHARS`] ASCII letters, digits, `-`, `_` or `.`.
fn check_requirements(requirements: &[String]) -> Result<(), DescriptorError> {
    if requirements.len() > REQUIREMENTS_MAX {
        return Err(DescriptorError::Requirements(format!(
            "at most {REQUIREMENTS_MAX} requirement ids"
        )));
    }
    let mut seen = BTreeSet::new();
    for id in requirements {
        if id.is_empty()
            || id.len() > REQUIREMENT_MAX_CHARS
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(DescriptorError::Requirements(format!(
                "requirement {id:?} is not 1 to {REQUIREMENT_MAX_CHARS} ASCII letters, digits, '-', '_' or '.'"
            )));
        }
        if !seen.insert(id.as_str()) {
            return Err(DescriptorError::Requirements(format!(
                "requirement {id:?} is listed twice"
            )));
        }
    }
    Ok(())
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
        ValueType::Number { min, max } => {
            let (Some(low), Some(high)) = (min.as_f64(), max.as_f64()) else {
                return Err(DescriptorError::Range(
                    "number bounds must be finite".into(),
                ));
            };
            if low.abs() > NUMBER_MAX_MAGNITUDE || high.abs() > NUMBER_MAX_MAGNITUDE {
                Err(DescriptorError::Range(format!(
                    "number bounds lie within -{NUMBER_MAX_MAGNITUDE}..={NUMBER_MAX_MAGNITUDE}"
                )))
            } else if low > high {
                Err(DescriptorError::Range("min is greater than max".into()))
            } else {
                Ok(())
            }
        }
        ValueType::IntegerList {
            min,
            max,
            max_items,
        } => {
            if min > max {
                return Err(DescriptorError::Range("min is greater than max".into()));
            }
            bound("max_items", *max_items, INTEGER_LIST_MAX_ITEMS)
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
        ValueType::Number { min, max } => {
            let n = value.as_f64().ok_or(ValueError::WrongType("a number"))?;
            if matches!((min.as_f64(), max.as_f64()), (Some(low), Some(high)) if (low..=high).contains(&n))
            {
                Ok(())
            } else {
                Err(ValueError::OutOfRange(format!(
                    "{value} is outside {min}..={max}"
                )))
            }
        }
        ValueType::IntegerList {
            min,
            max,
            max_items,
        } => {
            let items = value
                .as_array()
                .ok_or(ValueError::WrongType("an array of integers"))?;
            if items.len() > *max_items as usize {
                return Err(ValueError::OutOfRange(format!(
                    "{} items exceed the bound of {max_items}",
                    items.len()
                )));
            }
            for item in items {
                let n = item
                    .as_i64()
                    .ok_or(ValueError::WrongType("an array of integers"))?;
                if !(*min..=*max).contains(&n) {
                    return Err(ValueError::OutOfRange(format!(
                        "element {n} is outside {min}..={max}"
                    )));
                }
            }
            Ok(())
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
    /// The owner is not `[a-z][a-z0-9_-]*` of at most [`OWNER_MAX_CHARS`]
    /// characters.
    Owner(String),
    /// The summary is empty, too long or has a control character.
    Summary,
    /// No scope is listed.
    NoScope,
    /// A scope is listed twice.
    RepeatedScope(Scope),
    /// The declared bounds are incoherent.
    Range(String),
    /// A unit on a type that is not numeric.
    UnitOnNonNumeric,
    /// `set_union` on a type that is not a set.
    SetUnionOnNonSet,
    /// A ceiling or floor on a type that is not numeric.
    BoundOnNonNumeric,
    /// A restriction without a choice type and an `order` that lists each
    /// choice value exactly once.
    RestrictionOrder,
    /// An `order` on a kind other than a restriction.
    OrderWithoutRestriction,
    /// The edit merge rule, or its tie-break, does not fit the type.
    EditMerge(String),
    /// A requirement id is malformed or repeated, or there are too many.
    Requirements(String),
    /// A pending range's evidence or an external range's contract is not
    /// one line of 1 to [`SUMMARY_MAX_CHARS`] characters.
    RangeStatusText,
    /// A pending or external range on a key that is not nullable or whose
    /// default is not `null`: an unqualified range never ships an invented
    /// default.
    UnqualifiedDefault,
    /// The default fails its own type or range.
    Default(ValueError),
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner(owner) => write!(
                f,
                "owner {owner:?} is not [a-z][a-z0-9_-]* of at most {OWNER_MAX_CHARS} characters"
            ),
            Self::Summary => write!(
                f,
                "the summary must be one line of 1 to {SUMMARY_MAX_CHARS} characters"
            ),
            Self::NoScope => f.write_str("at least one scope is required"),
            Self::RepeatedScope(scope) => write!(f, "scope {scope:?} is listed twice"),
            Self::Range(why) => write!(f, "range: {why}"),
            Self::UnitOnNonNumeric => {
                f.write_str("only an integer, number or integer_list may carry a unit")
            }
            Self::SetUnionOnNonSet => f.write_str("set_union merge needs id_set or record_set"),
            Self::BoundOnNonNumeric => {
                f.write_str("a ceiling or floor needs integer, number or integer_list")
            }
            Self::RestrictionOrder => f.write_str(
                "a restriction needs a choice type and an order that lists each value once",
            ),
            Self::OrderWithoutRestriction => f.write_str("only a restriction carries an order"),
            Self::EditMerge(why) => write!(f, "edit_merge: {why}"),
            Self::Requirements(why) => write!(f, "requirements: {why}"),
            Self::RangeStatusText => write!(
                f,
                "the range status evidence or contract must be one line of 1 to {SUMMARY_MAX_CHARS} characters"
            ),
            Self::UnqualifiedDefault => {
                f.write_str("a pending or external range needs a nullable key with a null default")
            }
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
