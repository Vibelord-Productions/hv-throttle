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
//! # Keys and key families
//!
//! A key ([`SettingKey`]) is two to eight dot-separated segments. A segment
//! is literal, `[a-z][a-z0-9_]*`, or a parameter, `<name>` with the name in
//! the same alphabet. The first segment is literal, a key has at most
//! [`KEY_MAX_PARAMETERS`] parameter segments, and no parameter name repeats.
//! A key with a parameter segment is a template: it names a family of
//! concrete keys, such as `roles.<role>.effort` for `roles.planner.effort`.
//! Its descriptor carries `parameters`, one [`ParameterDomain`] per parameter
//! name: a closed list of values or an open domain of bounded length. Every
//! domain value is a literal segment, so a concrete key is always a valid
//! key. A descriptor of a key without parameter segments carries no
//! `parameters`.
//!
//! Layers store values under concrete keys only. [`Registry::lookup`] finds
//! the descriptor of a concrete key: the descriptor registered under exactly
//! that key, else the one template it instantiates (same segment count, equal
//! literals, each parameter value inside its domain). A concrete key whose
//! literals match a template but whose value lies outside a domain is
//! refused, and so is a template spelling. A registry in which two templates,
//! or a template and an exact key, can name the same concrete key is refused
//! ([`RegistryError::OverlappingKeys`]), so a lookup never depends on order.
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
//! [`Merge::SetUnion`], for the set types [`ValueType::IdSet`],
//! [`ValueType::ChoiceSet`] and [`ValueType::RecordSet`], where order
//! carries no meaning.
//!
//! [`EditMerge`] is the rule for two concurrent edits of one value at one
//! layer, which the profile writer applies when it rebases a stale write: a
//! conflict (the default), three-way set algebra, a join under a
//! [`TieBreak`], or a per-member maximum. Each rule fits only some types,
//! and a descriptor that pairs a rule with another type is refused. Set
//! algebra fits the three set types; an ordered list (id_list, choice_list,
//! integer_list) has no member algebra and takes a conflict or a join.
//!
//! # Types
//!
//! [`ValueType`] is a value's type and range. A numeric type (integer,
//! number, integer_list) declares `min` and `max`, its envelope, and may
//! name another key in `upper_from` or `lower_from`: a cross-key bound. The
//! named key is an exact integer or number key of the same unit; a joined
//! registry refuses any other target ([`RegistryError::BoundTarget`]) and
//! bounds that reference each other in a cycle ([`RegistryError::BoundCycle`]).
//! A document may name a key that another owner's part registers; only
//! [`Registry::join`] requires every target to be registered. The profile
//! writer tightens the envelope by the target's resolved value over the same
//! chain, never loosens it, and reports a value outside the tightened bound
//! or a target that resolves to nothing. This module checks values against
//! the envelope only.
//!
//! Text may declare a [`TextFormat`]: an `https://` URL, an absolute path, a
//! project path, an identifier or a prefix. A project path is relative and
//! has no `..` segment; whether it escapes the project through a symbolic
//! link or a sibling checkout is the owner's check when it uses the path.
//! A choice_set is an unordered subset of its listed values and a
//! choice_list an ordered subset of distinct values.
//!
//! A choice, choice_set or choice_list may carry `value_labels`, with one
//! display label for every allowed value and no other keys. Each label is
//! nonblank, at most [`DISPLAY_TEXT_MAX_CHARS`] characters, without control
//! characters. An absent map displays raw values; a present `null` is refused.
//! Clients display labels but send and store values. Labels never participate
//! in value validation, merge, ceiling resolution or layer revisions.
//! No descriptor carries the member yet: the field's own text says until when.
//!
//! # Values
//!
//! A value is carried as JSON ([`serde_json::Value`]) and validated against
//! its descriptor's [`ValueType`]. A `null` value means "unset" and is legal
//! only for a descriptor marked `nullable`; the consumer then applies the
//! fallback its summary names.
//!
//! # Compatibility
//!
//! Every field and type added after the first model is optional and is not
//! serialized when absent. A document written before key families, cross-key
//! bounds, text formats and choice subsets existed loads, serializes byte for
//! byte as it was written, and resolves as it did.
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
//! protection, requirements, template keys such as `roles.<role>.effort`,
//! cross-key bounds such as `delegation.max_concurrent_subagents` under
//! `throttle.per_trace_in_flight_limit`, prefix formats and ordered choice
//! lists, and [`Scope::from_import`] reads its scope spellings. An external
//! key it names imports as a descriptor with an external range. No importer
//! exists yet.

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
/// The most characters a display title or choice label may have.
pub const DISPLAY_TEXT_MAX_CHARS: usize = 64;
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
/// The most parameter segments a template key may have.
pub const KEY_MAX_PARAMETERS: usize = 2;
/// The most values a closed parameter domain may list.
pub const PARAMETER_DOMAIN_MAX_VALUES: usize = 256;
/// The most entries a text format's `forbidden` or `forbidden_prefixes` list
/// may have.
pub const TEXT_FORMAT_MAX_ENTRIES: usize = 64;
/// The most prefixes a descriptor may mark as run-only.
pub const RUN_ONLY_PREFIXES_MAX: usize = 64;

/// A registry key: two to [`KEY_MAX_SEGMENTS`] dot-separated segments. A
/// segment is literal, a lowercase ASCII letter followed by lowercase
/// letters, digits or `_`, or a parameter, `<name>` with the name in that
/// alphabet. The first segment is literal and is a namespace; it need not
/// name the owner. A key has at most [`KEY_MAX_PARAMETERS`] parameter
/// segments, each with its own name; a key with one is a template
/// ([`SettingKey::is_template`]).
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
        let mut parameters = BTreeSet::new();
        for (index, segment) in segments.iter().enumerate() {
            match parameter_name(segment) {
                None if is_segment(segment) => {}
                Some(name) if is_segment(name) => {
                    if index == 0 {
                        return Err(KeyError::ParameterFirst);
                    }
                    if !parameters.insert(name) {
                        return Err(KeyError::RepeatedParameter(name.to_owned()));
                    }
                    if parameters.len() > KEY_MAX_PARAMETERS {
                        return Err(KeyError::TooManyParameters);
                    }
                }
                _ => return Err(KeyError::BadSegment((*segment).to_owned())),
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

    /// Whether the key has a parameter segment, so it names a family of
    /// concrete keys rather than one key.
    pub fn is_template(&self) -> bool {
        self.0
            .split('.')
            .any(|segment| parameter_name(segment).is_some())
    }

    /// The names of the parameter segments, in key order; none for a
    /// concrete key.
    pub fn parameters(&self) -> impl Iterator<Item = &str> {
        self.0.split('.').filter_map(parameter_name)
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

/// The name inside a `<name>` segment; `None` for any other spelling. The
/// caller checks the name against the segment alphabet.
fn parameter_name(segment: &str) -> Option<&str> {
    segment.strip_prefix('<')?.strip_suffix('>')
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
    /// A segment that is neither `[a-z][a-z0-9_]*` nor `<name>` with a name
    /// in that alphabet, or one longer than [`KEY_SEGMENT_MAX_CHARS`].
    BadSegment(String),
    /// The first segment is a parameter; the namespace is always literal.
    ParameterFirst,
    /// More than [`KEY_MAX_PARAMETERS`] parameter segments.
    TooManyParameters,
    /// A parameter name appears twice in one key.
    RepeatedParameter(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "a key has at most {KEY_MAX_CHARS} characters"),
            Self::TooFewSegments => f.write_str("a key has at least two segments"),
            Self::TooManySegments => write!(f, "a key has at most {KEY_MAX_SEGMENTS} segments"),
            Self::BadSegment(segment) => write!(
                f,
                "segment {segment:?} is not [a-z][a-z0-9_]* or <[a-z][a-z0-9_]*> of at most {KEY_SEGMENT_MAX_CHARS} characters"
            ),
            Self::ParameterFirst => f.write_str("the first segment of a key is literal"),
            Self::TooManyParameters => write!(
                f,
                "a key has at most {KEY_MAX_PARAMETERS} parameter segments"
            ),
            Self::RepeatedParameter(name) => {
                write!(f, "parameter <{name}> appears twice in one key")
            }
        }
    }
}

impl std::error::Error for KeyError {}

/// The values one parameter segment of a template key may take. Every
/// value is a literal key segment, `[a-z][a-z0-9_]*` of at most
/// [`KEY_SEGMENT_MAX_CHARS`] characters, so substituting it keeps the key
/// valid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ParameterDomain {
    /// One of the listed values: 1 to [`PARAMETER_DOMAIN_MAX_VALUES`]
    /// literal segments, unique.
    Closed {
        /// The legal values.
        values: Vec<String>,
    },
    /// Any literal segment of at most `max_chars` characters, 1 to
    /// [`KEY_SEGMENT_MAX_CHARS`].
    Open {
        /// The character bound.
        max_chars: u32,
    },
}

impl ParameterDomain {
    /// Whether `value` lies in the domain.
    pub fn contains(&self, value: &str) -> bool {
        match self {
            Self::Closed { values } => values.iter().any(|v| v == value),
            Self::Open { max_chars } => is_segment(value) && value.len() <= *max_chars as usize,
        }
    }

    /// Whether some value lies in both domains. Two open domains always
    /// share the one-letter values.
    fn intersects(&self, that: &Self) -> bool {
        match (self, that) {
            (Self::Closed { values }, other) | (other, Self::Closed { values }) => {
                values.iter().any(|value| other.contains(value))
            }
            (Self::Open { .. }, Self::Open { .. }) => true,
        }
    }

    fn check(&self) -> Result<(), String> {
        match self {
            Self::Closed { values } => {
                if values.is_empty() || values.len() > PARAMETER_DOMAIN_MAX_VALUES {
                    return Err(format!(
                        "a closed domain lists 1 to {PARAMETER_DOMAIN_MAX_VALUES} values"
                    ));
                }
                let mut seen = BTreeSet::new();
                for value in values {
                    if !is_segment(value) {
                        return Err(format!("value {value:?} is not a literal key segment"));
                    }
                    if !seen.insert(value.as_str()) {
                        return Err(format!("value {value:?} is listed twice"));
                    }
                }
                Ok(())
            }
            Self::Open { max_chars } => {
                if *max_chars == 0 || *max_chars as usize > KEY_SEGMENT_MAX_CHARS {
                    Err(format!(
                        "an open domain's max_chars {max_chars} is outside 1..={KEY_SEGMENT_MAX_CHARS}"
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// The form a text value takes, beyond its character bound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TextFormat {
    /// An `https://` URL with an ASCII host, an optional port and no
    /// credentials, without whitespace.
    HttpsUrl,
    /// A POSIX absolute path: it starts with `/`.
    AbsolutePath,
    /// A path relative to the project root: not empty, not starting with
    /// `/` or `\`, and without a `..` segment, where both `/` and `\`
    /// separate segments. Whether the path escapes the project through a
    /// symbolic link or into a sibling checkout is the owner's check when it
    /// uses the path; this format cannot see the file system.
    ProjectPath,
    /// An identifier, `[A-Za-z_][A-Za-z0-9_-]*`, that is none of the
    /// `forbidden` words.
    Identifier {
        /// Reserved identifiers, compared exactly.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        forbidden: Vec<String>,
    },
    /// A prefix: not empty, without whitespace, and not starting with any of
    /// the `forbidden_prefixes`.
    Prefix {
        /// Prefixes the value may not start with, such as another surface's
        /// trusted prefix.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        forbidden_prefixes: Vec<String>,
    },
}

/// `[A-Za-z_][A-Za-z0-9_-]*`.
fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    matches!(chars.next(), Some('A'..='Z' | 'a'..='z' | '_'))
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Check that a format's own lists are coherent.
fn check_format(format: &TextFormat) -> Result<(), DescriptorError> {
    let (entries, name, prefixes) = match format {
        TextFormat::HttpsUrl | TextFormat::AbsolutePath | TextFormat::ProjectPath => {
            return Ok(());
        }
        TextFormat::Identifier { forbidden } => {
            (forbidden.as_slice(), "forbidden identifier", false)
        }
        TextFormat::Prefix { forbidden_prefixes } => {
            (forbidden_prefixes.as_slice(), "forbidden prefix", true)
        }
    };
    if entries.len() > TEXT_FORMAT_MAX_ENTRIES {
        return Err(DescriptorError::Format(format!(
            "a format lists at most {TEXT_FORMAT_MAX_ENTRIES} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for entry in entries {
        let valid = if prefixes {
            !entry.is_empty() && !entry.chars().any(|c| c.is_whitespace() || c.is_control())
        } else {
            is_identifier(entry)
        };
        if !valid || entry.chars().count() > CHOICE_MAX_CHARS {
            return Err(DescriptorError::Format(format!(
                "{name} {entry:?} is malformed or longer than {CHOICE_MAX_CHARS} characters"
            )));
        }
        if !seen.insert(entry.as_str()) {
            return Err(DescriptorError::Format(format!(
                "{name} {entry:?} is listed twice"
            )));
        }
    }
    Ok(())
}

/// Check a text value, already inside its character bound and free of
/// control characters, against its format.
fn check_text_format(format: &TextFormat, text: &str) -> Result<(), ValueError> {
    let refuse = |why: String| Err(ValueError::Format(why));
    match format {
        TextFormat::HttpsUrl => check_https_url(text).map_err(ValueError::Format),
        TextFormat::AbsolutePath if text.starts_with('/') => Ok(()),
        TextFormat::AbsolutePath => refuse(format!("{text:?} is not an absolute path")),
        TextFormat::ProjectPath => {
            if text.is_empty() {
                refuse("a project path is not empty".into())
            } else if text.starts_with(['/', '\\']) {
                refuse(format!("project path {text:?} is absolute"))
            } else if text.split(['/', '\\']).any(|segment| segment == "..") {
                refuse(format!("project path {text:?} has a .. segment"))
            } else {
                Ok(())
            }
        }
        TextFormat::Identifier { forbidden } => {
            if !is_identifier(text) {
                refuse(format!("{text:?} is not [A-Za-z_][A-Za-z0-9_-]*"))
            } else if forbidden.iter().any(|word| word == text) {
                refuse(format!("{text:?} is a reserved identifier"))
            } else {
                Ok(())
            }
        }
        TextFormat::Prefix { forbidden_prefixes } => {
            if text.is_empty() || text.chars().any(char::is_whitespace) {
                refuse(format!("prefix {text:?} is empty or has whitespace"))
            } else if let Some(taken) = forbidden_prefixes
                .iter()
                .find(|prefix| text.starts_with(prefix.as_str()))
            {
                refuse(format!(
                    "prefix {text:?} starts with the reserved {taken:?}"
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// An `https://` URL: a host of ASCII letters, digits, `-` and `.` (or a
/// bracketed IPv6 address), an optional port 1 to 65535, no `user@`
/// credentials and no whitespace.
fn check_https_url(text: &str) -> Result<(), String> {
    let rest = text
        .strip_prefix("https://")
        .ok_or_else(|| format!("{text:?} does not start with https://"))?;
    if text.chars().any(char::is_whitespace) {
        return Err(format!("URL {text:?} has whitespace"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("a URL setting never carries credentials".into());
    }
    let (host_ok, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (address, after) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("URL {text:?} has an unclosed IPv6 address"))?;
            let address_ok = !address.is_empty()
                && address
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
            if after.is_empty() {
                (address_ok, None)
            } else {
                let port = after
                    .strip_prefix(':')
                    .ok_or_else(|| format!("URL {text:?} has text after its IPv6 address"))?;
                (address_ok, Some(port))
            }
        }
        None => {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            let host_ok = !host.is_empty()
                && !host.starts_with(['.', '-'])
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
            (host_ok, port)
        }
    };
    if !host_ok {
        return Err(format!("URL {text:?} has no valid ASCII host"));
    }
    if let Some(port) = port {
        let valid = !port.is_empty()
            && port.len() <= 5
            && port.chars().all(|c| c.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|n| n != 0);
        if !valid {
            return Err(format!("URL {text:?} has a port outside 1..=65535"));
        }
    }
    Ok(())
}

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
    /// An upper bound: the broadest layer that sets it establishes the bound;
    /// narrower layers may only tighten it. The default is the fallback when
    /// no layer sets a value.
    Ceiling,
    /// A choice bound: the narrowest value by the descriptor's `order`
    /// decides.
    Restriction,
    /// A lower bound: the broadest layer that sets it establishes the bound;
    /// narrower layers may only tighten it. The default is the fallback when
    /// no layer sets a value.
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
    /// In an open session, a narrowing applies at the next act boundary; a
    /// widening waits for the next session start. No descriptor carries it
    /// until the engine reads the key per act.
    ActBoundary,
}

crate::model::wire_enum! {
    /// Which stored layers may set a key: `none`, or the family of a guarded
    /// key (settings-store design D4, rocket-review's condition C1). Every
    /// descriptor declares it; a key in a [`GUARDED_NAMESPACES`] namespace
    /// declares that namespace's family. It differs from `protected`
    /// (Rocket! RKT-CF-7), which says that loosening the value needs a
    /// separate human confirmation: the guard says which LAYERS may set the
    /// key at all, and is read when a stored layer is loaded.
    pub enum Guard {
        /// Any layer the key's scopes allow may set it.
        Unguarded = "none",
        /// What a run may do: modes, rules and protected paths.
        Permission = "permission",
        /// What a run or a team may spend.
        Budget = "budget",
        /// A secret or the place one is read from.
        Credential = "credential",
        /// Which account serves or pays.
        Account = "account",
        /// What a person must answer and for how long an answer holds.
        Approval = "approval",
        /// Which model serves and at what effort.
        Model = "model",
    }
}

/// The guarded namespaces: key prefixes, matched by whole segments, and the
/// family each one's keys declare. A key outside them may still be guarded
/// by its owner's choice. The rule names namespaces, never single keys.
pub const GUARDED_NAMESPACES: &[(&str, Guard)] = &[
    ("approval", Guard::Approval),
    ("commission.budget", Guard::Budget),
    ("inference.account", Guard::Account),
    ("inference.effort", Guard::Model),
    ("inference.model", Guard::Model),
    ("policy", Guard::Permission),
];

/// The guarded namespace `key` lies in, with its family, by whole segments.
pub fn guarded_namespace(key: &SettingKey) -> Option<(&'static str, Guard)> {
    let key = key.as_str();
    GUARDED_NAMESPACES.iter().copied().find(|(namespace, _)| {
        key.strip_prefix(namespace)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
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
    /// Operations retained by an operation index.
    Operations,
    /// Events retained by a stream.
    Events,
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
    /// parts per thousand; 1000 is one whole
    Thousandths,
    /// A fraction of a whole, 0 to 1 unless the range says otherwise.
    Fraction,
    /// Model tokens.
    Tokens,
    /// United States dollars.
    Usd,
}

/// The type and the range of a value.
///
/// A numeric type's `min` and `max` are its envelope. Its optional
/// `lower_from` and `upper_from` name another key whose resolved value
/// tightens the envelope (a cross-key bound); this module checks values
/// against the envelope only, and the profile writer applies the tightened
/// bound.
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
        /// A key whose resolved value raises the lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lower_from: Option<SettingKey>,
        /// A key whose resolved value lowers the upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upper_from: Option<SettingKey>,
    },
    /// A JSON number, such as a fraction, in `min..=max`. Bounds and values
    /// compare as `f64`; bounds lie within [`NUMBER_MAX_MAGNITUDE`].
    Number {
        /// The smallest legal value.
        min: serde_json::Number,
        /// The largest legal value.
        max: serde_json::Number,
        /// A key whose resolved value raises the lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lower_from: Option<SettingKey>,
        /// A key whose resolved value lowers the upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upper_from: Option<SettingKey>,
    },
    /// An ordered list of integers, each in `min..=max`; repeats are legal.
    /// A cross-key bound applies to each element.
    IntegerList {
        /// The smallest legal element.
        min: i64,
        /// The largest legal element.
        max: i64,
        /// The item bound.
        max_items: u32,
        /// A key whose resolved value raises the element lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lower_from: Option<SettingKey>,
        /// A key whose resolved value lowers the element upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upper_from: Option<SettingKey>,
    },
    /// Text of `min_chars` to `max_chars` characters, without control
    /// characters, in the declared format when there is one.
    Text {
        /// The character bound.
        max_chars: u32,
        /// The least number of characters, 1 to `max_chars`; absent for no
        /// minimum.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_chars: Option<u32>,
        /// The form the text takes; absent for plain text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<TextFormat>,
    },
    /// One of the listed values.
    Choice {
        /// The legal values, unique.
        values: Vec<String>,
    },
    /// An unordered subset of the listed values: order carries no meaning,
    /// duplicates are refused.
    ChoiceSet {
        /// The legal values, unique.
        values: Vec<String>,
    },
    /// An ordered subset of distinct listed values, at most `max_items`.
    ChoiceList {
        /// The legal values, unique.
        values: Vec<String>,
        /// The item bound, 1 to the number of values.
        max_items: u32,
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

    /// Whether the type is a set, where order carries no meaning: id_set,
    /// choice_set or record_set.
    pub fn is_set(&self) -> bool {
        matches!(
            self,
            Self::IdSet { .. } | Self::ChoiceSet { .. } | Self::RecordSet { .. }
        )
    }

    /// A numeric type's cross-key bounds: its `lower_from` and `upper_from`
    /// keys. Both `None` for every other type.
    pub fn bound_keys(&self) -> (Option<&SettingKey>, Option<&SettingKey>) {
        match self {
            Self::Integer {
                lower_from,
                upper_from,
                ..
            }
            | Self::Number {
                lower_from,
                upper_from,
                ..
            }
            | Self::IntegerList {
                lower_from,
                upper_from,
                ..
            } => (lower_from.as_ref(), upper_from.as_ref()),
            _ => (None, None),
        }
    }

    /// A numeric type's envelope, `min` and `max`, as JSON numbers; for an
    /// integer list, the element envelope. `None` for every other type.
    pub fn envelope(&self) -> Option<(serde_json::Number, serde_json::Number)> {
        match self {
            Self::Integer { min, max, .. } | Self::IntegerList { min, max, .. } => Some((
                serde_json::Number::from(*min),
                serde_json::Number::from(*max),
            )),
            Self::Number { min, max, .. } => Some((min.clone(), max.clone())),
            _ => None,
        }
    }
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// One registry entry. Every field after `guard` has a default, which is
/// not serialized, so a descriptor written before those fields existed
/// reads and writes unchanged; `guard`, like `merge`, is required (C1).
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
    /// Which stored layers may set the key (C1). Required: a descriptor
    /// written without it is refused whole.
    pub guard: Guard,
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
    /// Text prefixes whose values are legal only in the run scope. The rule
    /// is descriptor-driven so every key can use it without a key-name test.
    /// `hypervibe.settings-registry/1` revision 1: optional, omitted when
    /// absent; a present `null` is refused (one encoding, as
    /// `StateOwner.deployment_profiles`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub run_only_prefixes: Option<Vec<String>>,
    /// For a template key, the domain of each parameter segment, by
    /// parameter name; absent for every other key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<BTreeMap<String, ParameterDomain>>,
    /// Display labels keyed by every allowed choice value, with no extra keys.
    /// Only choice, choice_set and choice_list carry this member. Each label
    /// follows the line rules and has at most [`DISPLAY_TEXT_MAX_CHARS`]
    /// characters. An absent map leaves the raw values as their labels.
    /// `hypervibe.settings-registry/1` revision 2: optional, omitted when
    /// absent; a present `null` is refused.
    ///
    /// No descriptor carries `value_labels` until the tolerant readers of
    /// VIBE-3082 1.1 are installed, or until integration records that a
    /// settings descriptor never reaches a build older than its writer. This
    /// type refuses unknown fields, so an older build refuses the whole
    /// document of the first descriptor that carries the member. The scan in
    /// `tests/settings_value_labels.rs` fails by name on that first use.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub value_labels: Option<BTreeMap<String, String>>,
}

/// How a concrete key relates to a descriptor's key.
#[derive(Debug, PartialEq, Eq)]
enum Instance {
    /// The descriptor's own key, or a concrete instance of its template.
    Match,
    /// The literals match the template, but the value of this parameter
    /// lies outside its domain.
    Outside(String),
    /// Another key.
    NoMatch,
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

    /// Whether `key` is this descriptor's key or, for a template, a
    /// concrete key of its family: the same segment count, equal literals,
    /// and each parameter value inside its domain.
    pub fn matches(&self, key: &SettingKey) -> bool {
        self.instance(key) == Instance::Match
    }

    fn instance(&self, key: &SettingKey) -> Instance {
        if *key == self.key {
            return Instance::Match;
        }
        let Some(domains) = &self.parameters else {
            return Instance::NoMatch;
        };
        if key.is_template() {
            return Instance::NoMatch;
        }
        let pattern: Vec<&str> = self.key.as_str().split('.').collect();
        let concrete: Vec<&str> = key.as_str().split('.').collect();
        if pattern.len() != concrete.len()
            || pattern
                .iter()
                .zip(&concrete)
                .any(|(p, c)| parameter_name(p).is_none() && p != c)
        {
            return Instance::NoMatch;
        }
        for (p, c) in pattern.iter().zip(&concrete) {
            if let Some(name) = parameter_name(p)
                && !domains.get(name).is_some_and(|domain| domain.contains(c))
            {
                return Instance::Outside(name.to_owned());
            }
        }
        Instance::Match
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
        self.check_value_labels()?;
        if self.unit != Unit::None && !self.value_type.is_numeric() {
            return Err(DescriptorError::UnitOnNonNumeric);
        }
        if self.merge == Merge::SetUnion && !self.value_type.is_set() {
            return Err(DescriptorError::SetUnionOnNonSet);
        }
        self.check_kind()?;
        check_edit_merge(&self.edit_merge, &self.value_type)?;
        check_requirements(&self.requirements)?;
        check_run_only_prefixes(&self.run_only_prefixes, &self.value_type)?;
        self.check_parameters()?;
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

    fn check_value_labels(&self) -> Result<(), DescriptorError> {
        let Some(labels) = &self.value_labels else {
            return Ok(());
        };
        let refuse = |reason| DescriptorError::Range(format!("value_labels: {reason}"));
        let values = match &self.value_type {
            ValueType::Choice { values }
            | ValueType::ChoiceSet { values }
            | ValueType::ChoiceList { values, .. } => values,
            _ => {
                return Err(refuse(format!(
                    "{} is not a choice, choice_set or choice_list key",
                    self.key
                )));
            }
        };
        let allowed: BTreeSet<&str> = values.iter().map(String::as_str).collect();
        for value in &allowed {
            if !labels.contains_key(*value) {
                return Err(refuse(format!("missing key {value:?}")));
            }
        }
        for (value, label) in labels {
            if !allowed.contains(value.as_str()) {
                return Err(refuse(format!("extra key {value:?}")));
            }
            let reason = if label.trim().is_empty() {
                Some("empty label")
            } else if label.chars().count() > DISPLAY_TEXT_MAX_CHARS {
                Some("label too long")
            } else if !is_line(label) {
                Some("label containing a control character")
            } else {
                None
            };
            if let Some(reason) = reason {
                return Err(refuse(format!("key {value:?}: {reason}")));
            }
        }
        Ok(())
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

    /// A template key carries one valid domain per parameter name and no
    /// other; every other key carries no `parameters`.
    fn check_parameters(&self) -> Result<(), DescriptorError> {
        let names: BTreeSet<&str> = self.key.parameters().collect();
        let Some(domains) = &self.parameters else {
            return if names.is_empty() {
                Ok(())
            } else {
                Err(DescriptorError::Parameters(
                    "a template key needs a domain for each parameter".into(),
                ))
            };
        };
        if names.is_empty() {
            return Err(DescriptorError::Parameters(
                "only a template key carries parameters".into(),
            ));
        }
        let declared: BTreeSet<&str> = domains.keys().map(String::as_str).collect();
        if declared != names {
            return Err(DescriptorError::Parameters(format!(
                "the domains name {declared:?}, but the key's parameters are {names:?}"
            )));
        }
        for (name, domain) in domains {
            domain
                .check()
                .map_err(|why| DescriptorError::Parameters(format!("<{name}>: {why}")))?;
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

/// Check the descriptor-driven prefixes that reserve text values for runs.
fn check_run_only_prefixes(
    prefixes: &Option<Vec<String>>,
    value_type: &ValueType,
) -> Result<(), DescriptorError> {
    let Some(prefixes) = prefixes else {
        return Ok(());
    };
    if !matches!(value_type, ValueType::Text { .. }) {
        return Err(DescriptorError::RunOnlyPrefixes(
            "the property needs a text value type".to_owned(),
        ));
    }
    if prefixes.is_empty() {
        return Err(DescriptorError::RunOnlyPrefixes(
            "an empty list is refused; omit the member instead".to_owned(),
        ));
    }
    if prefixes.len() > RUN_ONLY_PREFIXES_MAX {
        return Err(DescriptorError::RunOnlyPrefixes(format!(
            "the list holds at most {RUN_ONLY_PREFIXES_MAX} prefixes"
        )));
    }
    let mut seen = BTreeSet::new();
    for prefix in prefixes {
        if prefix.is_empty()
            || prefix.chars().count() > CHOICE_MAX_CHARS
            || prefix.chars().any(char::is_control)
            || !seen.insert(prefix)
        {
            return Err(DescriptorError::RunOnlyPrefixes(
                "each prefix must be non-empty, bounded, printable, and unique".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Check that an edit merge rule, and a join's tie-break, fit the type. Set
/// algebra fits the set types (id_set, choice_set, record_set); an ordered
/// list has no member algebra, so choice_list, like id_list, takes a
/// conflict or a join.
fn check_edit_merge(edit_merge: &EditMerge, value_type: &ValueType) -> Result<(), DescriptorError> {
    let refuse = |why: &str| Err(DescriptorError::EditMerge(why.to_owned()));
    match edit_merge {
        EditMerge::Conflict => Ok(()),
        EditMerge::SetAlgebra if value_type.is_set() => Ok(()),
        EditMerge::SetAlgebra => refuse("set_algebra needs id_set, choice_set or record_set"),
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

/// Check that a type's declared bounds are coherent. A cross-key bound's
/// target is checked against the whole registry, not here.
fn check_type(value_type: &ValueType) -> Result<(), DescriptorError> {
    match value_type {
        ValueType::Bool => Ok(()),
        ValueType::Integer { min, max, .. } => {
            if min > max {
                Err(DescriptorError::Range("min is greater than max".into()))
            } else {
                Ok(())
            }
        }
        ValueType::Number { min, max, .. } => {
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
            ..
        } => {
            if min > max {
                return Err(DescriptorError::Range("min is greater than max".into()));
            }
            bound("max_items", *max_items, INTEGER_LIST_MAX_ITEMS)
        }
        ValueType::Text {
            max_chars,
            min_chars,
            format,
        } => {
            bound("max_chars", *max_chars, TEXT_MAX_CHARS)?;
            if let Some(min) = min_chars {
                bound("min_chars", *min, *max_chars)?;
            }
            format.as_ref().map_or(Ok(()), check_format)
        }
        ValueType::Choice { values } | ValueType::ChoiceSet { values } => check_choices(values),
        ValueType::ChoiceList { values, max_items } => {
            check_choices(values)?;
            let listed = u32::try_from(values.len()).unwrap_or(u32::MAX);
            bound("max_items", *max_items, listed)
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

/// The listed values of a choice, choice_set or choice_list: at least one,
/// unique, each 1 to [`CHOICE_MAX_CHARS`] characters without control
/// characters.
fn check_choices(values: &[String]) -> Result<(), DescriptorError> {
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
        ValueType::Integer { min, max, .. } => {
            let n = value.as_i64().ok_or(ValueError::WrongType("an integer"))?;
            if (*min..=*max).contains(&n) {
                Ok(())
            } else {
                Err(ValueError::OutOfRange(format!(
                    "{n} is outside {min}..={max}"
                )))
            }
        }
        ValueType::Number { min, max, .. } => {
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
            ..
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
        ValueType::Text {
            max_chars,
            min_chars,
            format,
        } => {
            let text = value.as_str().ok_or(ValueError::WrongType("a string"))?;
            let chars = text.chars().count();
            if chars > *max_chars as usize {
                Err(ValueError::OutOfRange(format!(
                    "the text is longer than {max_chars} characters"
                )))
            } else if min_chars.is_some_and(|min| chars < min as usize) {
                Err(ValueError::OutOfRange(format!(
                    "the text is shorter than {} characters",
                    min_chars.unwrap_or_default()
                )))
            } else if text.chars().any(char::is_control) {
                Err(ValueError::OutOfRange(
                    "the text has a control character".into(),
                ))
            } else if let Some(format) = format {
                check_text_format(format, text)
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
        ValueType::ChoiceSet { values } | ValueType::ChoiceList { values, .. } => {
            let items = value
                .as_array()
                .ok_or(ValueError::WrongType("an array of choices"))?;
            if let ValueType::ChoiceList { max_items, .. } = value_type
                && items.len() > *max_items as usize
            {
                return Err(ValueError::OutOfRange(format!(
                    "{} items exceed the bound of {max_items}",
                    items.len()
                )));
            }
            let mut seen = BTreeSet::new();
            for item in items {
                let text = item
                    .as_str()
                    .ok_or(ValueError::WrongType("an array of choices"))?;
                if !values.iter().any(|v| v == text) {
                    return Err(ValueError::OutOfRange(format!(
                        "{text:?} is not a listed choice"
                    )));
                }
                if !seen.insert(text) {
                    return Err(ValueError::OutOfRange(format!(
                        "choice {text:?} appears twice"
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
    /// A text value does not take its declared [`TextFormat`].
    Format(String),
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset => f.write_str("the key is not nullable, so it cannot be unset"),
            Self::WrongType(wanted) => write!(f, "the value must be {wanted}"),
            Self::OutOfRange(why) | Self::Format(why) => f.write_str(why),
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
    /// A template key without a valid domain for each parameter, or a
    /// concrete key that carries `parameters`.
    Parameters(String),
    /// A text format whose `forbidden` or `forbidden_prefixes` list is
    /// malformed, repeated or too long.
    Format(String),
    /// A run-only value prefix list is malformed or does not apply to text.
    RunOnlyPrefixes(String),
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
            Self::SetUnionOnNonSet => {
                f.write_str("set_union merge needs id_set, choice_set or record_set")
            }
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
            Self::Parameters(why) => write!(f, "parameters: {why}"),
            Self::Format(why) => write!(f, "format: {why}"),
            Self::RunOnlyPrefixes(why) => write!(f, "run_only_prefixes: {why}"),
        }
    }
}

impl std::error::Error for DescriptorError {}

/// Why a cross-key bound's target cannot bound its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundTargetError {
    /// No part of the joined registry registers the target.
    Unknown,
    /// The target is a template key or a concrete instance of one; a bound
    /// names one exact key.
    Template,
    /// The target's unit differs from the bounded key's.
    Unit,
    /// The target is neither an integer nor a number: a bound is one number.
    NotNumeric,
}

impl fmt::Display for BoundTargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "it is not registered",
            Self::Template => "it is a template key or an instance of one",
            Self::Unit => "its unit differs",
            Self::NotNumeric => "it is not an integer or a number",
        })
    }
}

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
    /// Two keys can name the same concrete key: two templates whose
    /// families meet, or a template and an exact key of its family.
    OverlappingKeys {
        /// The first key, in key order.
        first: SettingKey,
        /// The second key.
        second: SettingKey,
    },
    /// A key's `lower_from` or `upper_from` names a key that cannot bound
    /// it.
    BoundTarget {
        /// The bounded key.
        key: SettingKey,
        /// The named target.
        target: SettingKey,
        /// Why.
        error: BoundTargetError,
    },
    /// Cross-key bounds reference each other in a cycle: each key names the
    /// next, and the last names the first.
    BoundCycle(Vec<SettingKey>),
    /// A key in a guarded namespace declares another guard than the
    /// namespace's family (C1).
    Guard {
        /// The key.
        key: SettingKey,
        /// The guarded namespace it lies in.
        namespace: &'static str,
        /// The namespace's family.
        family: Guard,
        /// The guard the descriptor declares.
        declared: Guard,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(schema) => write!(f, "schema {schema:?} is not {REGISTRY_SCHEMA}"),
            Self::DuplicateKey(key) => write!(f, "{key} is registered twice"),
            Self::Descriptor { key, error } => write!(f, "{key}: {error}"),
            Self::OverlappingKeys { first, second } => {
                write!(f, "{first} and {second} can name the same concrete key")
            }
            Self::BoundTarget { key, target, error } => {
                write!(f, "{key} is bounded by {target}, but {error}")
            }
            Self::BoundCycle(keys) => {
                let names: Vec<&str> = keys.iter().map(SettingKey::as_str).collect();
                write!(f, "cross-key bounds form a cycle: {}", names.join(" -> "))
            }
            Self::Guard {
                key,
                namespace,
                family,
                declared,
            } => write!(
                f,
                "{key} is in the guarded namespace {namespace}, whose keys declare guard {family}, but it declares {declared}"
            ),
        }
    }
}

impl std::error::Error for RegistryError {}

/// Why a value at a scope is refused by a registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingError {
    /// The key is not registered and instantiates no template.
    UnknownKey(String),
    /// The key is a template spelling; a value is stored under a concrete
    /// key of its family.
    NotConcrete(SettingKey),
    /// The key's literals match a template, but a parameter value lies
    /// outside its domain.
    OutsideDomain {
        /// The concrete key.
        key: SettingKey,
        /// The template whose literals it matches.
        template: SettingKey,
        /// The parameter whose value lies outside its domain.
        parameter: String,
    },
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
            Self::NotConcrete(key) => write!(
                f,
                "{key} is a template; store a value under a concrete key of its family"
            ),
            Self::OutsideDomain {
                key,
                template,
                parameter,
            } => write!(
                f,
                "{key} matches {template}, but its <{parameter}> value lies outside the domain"
            ),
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
    /// Validate a document: its schema, every descriptor, unique keys, key
    /// families that never meet, and cross-key bounds whose registered
    /// targets fit and form no cycle. A target the document does not
    /// register may belong to another owner's part; [`Registry::join`]
    /// requires it.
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
        check_joined(&descriptors, false)?;
        Ok(Self { descriptors })
    }

    /// Parse and validate a JSON document.
    pub fn from_json(text: &str) -> Result<Self, RegistryLoadError> {
        let document: RegistryDocument =
            serde_json::from_str(text).map_err(|e| RegistryLoadError::Json(e.to_string()))?;
        Self::from_document(document).map_err(RegistryLoadError::Registry)
    }

    /// Join registries from several owners. The result is validated as one
    /// registry, so a key registered by two of them, two families that meet
    /// and a cross-key bound cycle across parts are refused, and every
    /// cross-key bound must name a key some part registers.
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
        check_joined(&descriptors, true)?;
        Ok(Self { descriptors })
    }

    /// The document form, descriptors ordered by key.
    pub fn to_document(&self) -> RegistryDocument {
        RegistryDocument {
            schema: REGISTRY_SCHEMA.to_owned(),
            settings: self.descriptors.values().cloned().collect(),
        }
    }

    /// The descriptor that governs `key`: the one registered under exactly
    /// that spelling (a template spelling finds its template), else the
    /// template whose family the concrete `key` belongs to.
    pub fn get(&self, key: &str) -> Option<&SettingDescriptor> {
        let key = SettingKey::parse(key).ok()?;
        self.descriptors
            .get(&key)
            .or_else(|| self.templates().find(|d| d.matches(&key)))
    }

    /// The concrete key a value is stored under and the descriptor that
    /// governs it: the descriptor registered under exactly `key`, else the
    /// one template it instantiates.
    ///
    /// # Errors
    ///
    /// [`SettingError::NotConcrete`] for a template spelling,
    /// [`SettingError::OutsideDomain`] when the literals match a template but
    /// a parameter value lies outside its domain, and
    /// [`SettingError::UnknownKey`] otherwise.
    pub fn lookup(&self, key: &str) -> Result<(SettingKey, &SettingDescriptor), SettingError> {
        let parsed =
            SettingKey::parse(key).map_err(|_| SettingError::UnknownKey(key.to_owned()))?;
        if parsed.is_template() {
            return Err(SettingError::NotConcrete(parsed));
        }
        if let Some(descriptor) = self.descriptors.get(&parsed) {
            return Ok((parsed, descriptor));
        }
        let mut outside = None;
        for template in self.templates() {
            match template.instance(&parsed) {
                Instance::Match => return Ok((parsed, template)),
                Instance::Outside(parameter) => {
                    if outside.is_none() {
                        outside = Some((template.key.clone(), parameter));
                    }
                }
                Instance::NoMatch => {}
            }
        }
        Err(match outside {
            Some((template, parameter)) => SettingError::OutsideDomain {
                key: parsed,
                template,
                parameter,
            },
            None => SettingError::UnknownKey(key.to_owned()),
        })
    }

    /// Every descriptor, ordered by key; template descriptors included.
    pub fn iter(&self) -> impl Iterator<Item = &SettingDescriptor> {
        self.descriptors.values()
    }

    /// Every template descriptor, ordered by key.
    pub fn templates(&self) -> impl Iterator<Item = &SettingDescriptor> {
        self.descriptors.values().filter(|d| d.key.is_template())
    }

    /// The number of registered keys, templates included.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// Whether no key is registered.
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    /// Check that `value` may be stored for the concrete `key` at `scope`.
    pub fn check(&self, key: &str, scope: Scope, value: &Value) -> Result<(), SettingError> {
        let (key, descriptor) = self.lookup(key)?;
        if !descriptor.allows(scope) {
            return Err(SettingError::Scope { key, scope });
        }
        if scope != Scope::Run
            && descriptor
                .run_only_prefixes
                .as_ref()
                .is_some_and(|prefixes| {
                    value.as_str().is_some_and(|candidate| {
                        prefixes.iter().any(|prefix| candidate.starts_with(prefix))
                    })
                })
        {
            return Err(SettingError::Value {
                key,
                error: ValueError::Format(
                    "values with a run-only prefix are only allowed at run scope".to_owned(),
                ),
            });
        }
        descriptor
            .check_value(value)
            .map_err(|error| SettingError::Value { key, error })
    }

    /// The documentation lines, `key = default`, ordered by key.
    pub fn doc_lines(&self) -> Vec<String> {
        self.iter().map(SettingDescriptor::doc_line).collect()
    }
}

/// Whether two descriptors' keys can name the same concrete key. Two exact
/// keys never do (a repeated key is refused separately).
fn overlaps(a: &SettingDescriptor, b: &SettingDescriptor) -> bool {
    let (Some(a_domains), Some(b_domains)) = (&a.parameters, &b.parameters) else {
        return a.matches(&b.key) || b.matches(&a.key);
    };
    let a_segments: Vec<&str> = a.key.as_str().split('.').collect();
    let b_segments: Vec<&str> = b.key.as_str().split('.').collect();
    a_segments.len() == b_segments.len()
        && a_segments.iter().zip(&b_segments).all(|(x, y)| {
            match (parameter_name(x), parameter_name(y)) {
                (None, None) => x == y,
                (Some(p), None) => a_domains.get(p).is_some_and(|d| d.contains(y)),
                (None, Some(q)) => b_domains.get(q).is_some_and(|d| d.contains(x)),
                (Some(p), Some(q)) => match (a_domains.get(p), b_domains.get(q)) {
                    (Some(d), Some(e)) => d.intersects(e),
                    _ => false,
                },
            }
        })
}

/// The registry-wide rules: no two families meet, every cross-key bound
/// target that is registered is an exact integer or number key of the same
/// unit, and no bounds cycle. With `whole`, every target must be
/// registered.
fn check_joined(
    descriptors: &BTreeMap<SettingKey, SettingDescriptor>,
    whole: bool,
) -> Result<(), RegistryError> {
    for descriptor in descriptors.values() {
        if let Some((namespace, family)) = guarded_namespace(&descriptor.key)
            && descriptor.guard != family
        {
            return Err(RegistryError::Guard {
                key: descriptor.key.clone(),
                namespace,
                family,
                declared: descriptor.guard,
            });
        }
    }
    let templates: Vec<&SettingDescriptor> = descriptors
        .values()
        .filter(|d| d.key.is_template())
        .collect();
    for template in &templates {
        for other in descriptors.values() {
            let pair_seen = other.key.is_template() && other.key <= template.key;
            if !pair_seen && overlaps(template, other) {
                let (first, second) = if template.key < other.key {
                    (template.key.clone(), other.key.clone())
                } else {
                    (other.key.clone(), template.key.clone())
                };
                return Err(RegistryError::OverlappingKeys { first, second });
            }
        }
    }
    for descriptor in descriptors.values() {
        let (lower, upper) = descriptor.value_type.bound_keys();
        for target in [lower, upper].into_iter().flatten() {
            let refuse = |error| {
                Err(RegistryError::BoundTarget {
                    key: descriptor.key.clone(),
                    target: target.clone(),
                    error,
                })
            };
            if target.is_template() {
                return refuse(BoundTargetError::Template);
            }
            match descriptors.get(target) {
                Some(bound) => {
                    if !matches!(
                        bound.value_type,
                        ValueType::Integer { .. } | ValueType::Number { .. }
                    ) {
                        return refuse(BoundTargetError::NotNumeric);
                    }
                    if bound.unit != descriptor.unit {
                        return refuse(BoundTargetError::Unit);
                    }
                }
                None if templates.iter().any(|t| t.matches(target)) => {
                    return refuse(BoundTargetError::Template);
                }
                None if whole => return refuse(BoundTargetError::Unknown),
                None => {}
            }
        }
    }
    match bound_cycle(descriptors) {
        Some(cycle) => Err(RegistryError::BoundCycle(cycle)),
        None => Ok(()),
    }
}

/// Where a key stands in the cycle search.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    /// On the current path.
    Open,
    /// Fully explored; on no cycle.
    Done,
}

/// The first cycle of cross-key bounds among registered keys, in key order,
/// as the keys from the first one revisited; `None` when there is none.
fn bound_cycle(descriptors: &BTreeMap<SettingKey, SettingDescriptor>) -> Option<Vec<SettingKey>> {
    let mut visits = BTreeMap::new();
    let mut path = Vec::new();
    descriptors
        .keys()
        .find_map(|key| visit_bounds(key, descriptors, &mut visits, &mut path))
}

fn visit_bounds<'a>(
    key: &'a SettingKey,
    descriptors: &'a BTreeMap<SettingKey, SettingDescriptor>,
    visits: &mut BTreeMap<&'a SettingKey, Visit>,
    path: &mut Vec<&'a SettingKey>,
) -> Option<Vec<SettingKey>> {
    match visits.get(key) {
        Some(Visit::Done) => return None,
        Some(Visit::Open) => {
            let start = path.iter().position(|k| *k == key).unwrap_or_default();
            return Some(path[start..].iter().copied().cloned().collect());
        }
        None => {}
    }
    visits.insert(key, Visit::Open);
    path.push(key);
    if let Some(descriptor) = descriptors.get(key) {
        let (lower, upper) = descriptor.value_type.bound_keys();
        for target in [lower, upper].into_iter().flatten() {
            if let Some((target, _)) = descriptors.get_key_value(target)
                && let Some(cycle) = visit_bounds(target, descriptors, visits, path)
            {
                return Some(cycle);
            }
        }
    }
    path.pop();
    visits.insert(key, Visit::Done);
    None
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
