//! The two documents a paired phone reads through the relay road (AV-G9;
//! hypervibe-service's member lists of 23 November 2026, rocket-review's
//! pre-read and the coordinator's ruling on what crosses).
//!
//! - `hypervibe.settings-relay/1`: `command.config.show` on the relay road,
//!   under [`SETTINGS_RELAY_MEDIA_TYPE`]. A setting's value crosses only when
//!   its descriptor's kind is bool, integer, number or choice and its compact
//!   JSON is at most [`RELAY_VALUE_MAX_BYTES`]; every other row says why it is
//!   held back ([`HeldBack`]) and how long the value is. The kind is the
//!   handler's guard (it never travels); this decoder checks the shape: a value
//!   is a JSON bool, number, string or null, never an array or object, and a
//!   row carries exactly one of the two forms. A key whose guard is credential
//!   or account is omitted by the handler, not masked.
//! - `hypervibe.sessions-relay/1`: `command.session.history` on the relay
//!   road, under [`SESSIONS_RELAY_MEDIA_TYPE`]: the local sessions page
//!   without a workspace root, which these types cannot hold.
//!
//! Each document refuses an unknown member; an absent member is left out,
//! never written as `null`. The registry rows that name the two media types
//! are `command.config.show` (registry 0.17.20) and `command.session.history`
//! (0.17.16).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::control::{CONFIG_SHOW_SETTINGS_MAX, StoredLayers};
use crate::conversation::session_list::Attention;
use crate::ident::{self, BoundedVec, PAGE_MAX_ITEMS};
use crate::model::wire_enum;
use crate::ports::identity::{NativeSessionId, ObservationKind};
use crate::settings::{Scope, SettingKey};

/// The settings relay document's schema id.
pub const SETTINGS_RELAY_SCHEMA: &str = "hypervibe.settings-relay/1";
/// The media type the relay road answers `command.config.show` under.
pub const SETTINGS_RELAY_MEDIA_TYPE: &str = "application/vnd.hypervibe.settings-relay.v1+json";
/// The sessions relay document's schema id.
pub const SESSIONS_RELAY_SCHEMA: &str = "hypervibe.sessions-relay/1";
/// The media type the relay road answers `command.session.history` under.
pub const SESSIONS_RELAY_MEDIA_TYPE: &str = "application/vnd.hypervibe.sessions-relay.v1+json";
/// The most bytes a setting's value may take in compact JSON to cross.
pub const RELAY_VALUE_MAX_BYTES: usize = 256;
/// The most bytes one answer on the relay road may take (60 KiB, under the
/// relay's 64 KiB frame with headroom). The handler measures it; an answer
/// it cannot fit is refused by name, never cut.
pub const RELAY_ANSWER_MAX_BYTES: usize = 61_440;
/// The most labels a relay sessions page lists.
pub const RELAY_LABELS_MAX: usize = 200;
/// The most characters of a beta project label.
pub const PROJECT_NAME_MAX_CHARS: u32 = 64;

/// Whether `c` is trimmed from the edges of a project label: Unicode
/// White_Space (Rust's [`char::is_whitespace`]) and U+FEFF. Together they
/// hold every character JavaScript's `String.prototype.trim` removes, so a
/// label this crate admits is equal to its own `trim()` in a browser
/// (ONE-PROJECT-LABEL-RULE, VIBE-3817: Rust's trim kept U+FEFF, the page's
/// trim removed it, and one such label made the whole session list
/// unavailable).
pub fn is_project_label_edge(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

/// A beta project label: the one rule for what a label holds, read by the
/// service when it admits a label and by every document that carries one
/// (ONE-PROJECT-LABEL-RULE, integration keeps the rule, 26 November 2026).
///
/// A label is 1 to [`PROJECT_NAME_MAX_CHARS`] characters, starts and ends
/// with no [edge character](is_project_label_edge), and holds no control
/// character and no direction control ([`ident::is_direction_control`]);
/// case is kept, and an edge character inside the label stays.
///
/// [`ProjectLabel::admit`] takes text a person typed and trims its edges
/// first; decoding (and [`TryFrom<String>`]) is strict and refuses any text
/// that `admit` would change, so a document never carries a form a reader
/// refuses. The shared cases are `conformance/project-label/cases.json`,
/// which `HV_SCHEMA_BLESS=1 cargo test -p hv-contracts --test project_label`
/// writes from this type.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProjectLabel(String);

/// Why text is not a project label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectLabelInvalid {
    /// Nothing is left once the edges are trimmed.
    Empty,
    /// More than [`PROJECT_NAME_MAX_CHARS`] characters.
    TooLong,
    /// A control character.
    ControlCharacter,
    /// A direction control.
    DirectionControl,
    /// The text starts or ends with an edge character: [`ProjectLabel::admit`]
    /// would trim it, so a decoder refuses it. `admit` never answers this.
    EdgeCharacter,
}

impl ProjectLabelInvalid {
    /// The refusal's code.
    pub fn code(self) -> &'static str {
        match self {
            ProjectLabelInvalid::Empty => "empty",
            ProjectLabelInvalid::TooLong => "too_long",
            ProjectLabelInvalid::ControlCharacter => "control_character",
            ProjectLabelInvalid::DirectionControl => "direction_control",
            ProjectLabelInvalid::EdgeCharacter => "edge_character",
        }
    }
}

impl std::fmt::Display for ProjectLabelInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let words = match self {
            ProjectLabelInvalid::Empty => "a project label is empty",
            ProjectLabelInvalid::TooLong => "a project label is longer than 64 characters",
            ProjectLabelInvalid::ControlCharacter => "a project label holds a control character",
            ProjectLabelInvalid::DirectionControl => "a project label holds a direction control",
            ProjectLabelInvalid::EdgeCharacter => {
                "a project label starts or ends with a space or an invisible character"
            }
        };
        f.write_str(words)
    }
}

impl std::error::Error for ProjectLabelInvalid {}

impl ProjectLabel {
    /// The label `raw` names: its edges trimmed, then checked. The service
    /// calls this when it admits a label, and on a label it stored before
    /// this rule, so a stored edge character is read in the normal form.
    pub fn admit(raw: &str) -> Result<Self, ProjectLabelInvalid> {
        let label = raw.trim_matches(is_project_label_edge);
        check_project_label(label)?;
        Ok(ProjectLabel(label.to_owned()))
    }

    /// The label's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The label's text, owned.
    pub fn into_string(self) -> String {
        self.0
    }
}

fn check_project_label(label: &str) -> Result<(), ProjectLabelInvalid> {
    if label.is_empty() {
        return Err(ProjectLabelInvalid::Empty);
    }
    if label.chars().any(char::is_control) {
        return Err(ProjectLabelInvalid::ControlCharacter);
    }
    if label.chars().any(ident::is_direction_control) {
        return Err(ProjectLabelInvalid::DirectionControl);
    }
    if label.chars().count() > PROJECT_NAME_MAX_CHARS as usize {
        return Err(ProjectLabelInvalid::TooLong);
    }
    Ok(())
}

impl TryFrom<String> for ProjectLabel {
    type Error = ProjectLabelInvalid;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if !text.is_empty() && text.trim_matches(is_project_label_edge).len() != text.len() {
            return Err(ProjectLabelInvalid::EdgeCharacter);
        }
        check_project_label(&text)?;
        Ok(ProjectLabel(text))
    }
}

impl From<ProjectLabel> for String {
    fn from(label: ProjectLabel) -> Self {
        label.0
    }
}

impl std::fmt::Display for ProjectLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

wire_enum! {
    /// What a setting applies to.
    pub enum AppliesTo {
        /// Runs: the value is pinned when a run starts.
        Runs = "runs",
        /// The session.
        Session = "session",
        /// Runs of `hyper exec` alone: read when an exec run starts, by no
        /// serve or Hyper session (the service's by-name list, each key with
        /// its read site cited).
        ExecRuns = "exec_runs",
        /// The terminal's attach view alone: a client setting no run reads
        /// (the service's by-name list, each key with its read site cited).
        TerminalView = "terminal_view",
        /// Not applied to runs yet: a registered key that no run reads today
        /// (the service's census, held by name); `at` still says when it
        /// would take effect once read.
        NotYet = "not_yet",
    }
}

wire_enum! {
    /// When a changed value takes effect (the descriptor's reload).
    pub enum AppliesAt {
        /// At the start of a run.
        Start = "start",
        /// After a restart.
        Restart = "restart",
        /// At a stage boundary.
        Stage = "stage",
        /// At an act boundary.
        Act = "act",
        /// At once.
        Hot = "hot",
    }
}

/// When and to what a setting applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Applies {
    /// What it applies to.
    pub to: AppliesTo,
    /// When a change takes effect.
    pub at: AppliesAt,
}

wire_enum! {
    /// Why a setting's value does not cross the relay road.
    pub enum HeldBack {
        /// Its kind never crosses (anything but bool, integer, number and
        /// choice).
        Kind = "kind",
        /// One of the four kinds, longer than [`RELAY_VALUE_MAX_BYTES`].
        Size = "size",
    }
}

/// One setting as the relay road carries it: its value, or why it is held
/// back and how long it is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SettingsRelayRowWire", into = "SettingsRelayRowWire")]
pub struct SettingsRelayRow {
    /// The registered key.
    pub key: SettingKey,
    /// The value, or why it is held back.
    pub shown: RelayValue,
    /// The winning layer's scope, never its subject id; `None` for the
    /// default.
    pub scope: Option<Scope>,
    /// The setting's revision.
    pub revision: u64,
    /// When and to what it applies.
    pub applies: Applies,
}

/// A setting's value on the relay road.
#[derive(Clone, Debug, PartialEq)]
pub enum RelayValue {
    /// The effective value: a JSON bool, number, string or null, at most
    /// [`RELAY_VALUE_MAX_BYTES`] in compact JSON.
    Value(Value),
    /// Held back, with the value's length in compact JSON bytes.
    HeldBack {
        /// Why.
        why: HeldBack,
        /// How long the value is.
        value_bytes: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsRelayRowWire {
    key: SettingKey,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value"
    )]
    value: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    held_back: Option<HeldBack>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    value_bytes: Option<u64>,
    #[serde(deserialize_with = "ident::nullable")]
    scope: Option<Scope>,
    revision: u64,
    applies: Applies,
}

/// A present `value` member, `null` included: null is a true effective
/// value (an unbounded ceiling, a pending range), so it reads as
/// `Some(Value::Null)`, never as absent.
fn present_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// Why `value` cannot cross as a relay value, or `None`.
pub fn relay_value_problem(value: &Value) -> Option<&'static str> {
    if value.is_array() || value.is_object() {
        return Some("a relay value is a bool, number, string or null, never an array or object");
    }
    match serde_json::to_vec(value) {
        Ok(bytes) if bytes.len() <= RELAY_VALUE_MAX_BYTES => None,
        Ok(_) => Some("a relay value is at most 256 bytes in compact JSON"),
        Err(_) => Some("a relay value does not encode"),
    }
}

impl TryFrom<SettingsRelayRowWire> for SettingsRelayRow {
    type Error = &'static str;

    fn try_from(w: SettingsRelayRowWire) -> Result<Self, Self::Error> {
        let shown = match (w.value, w.held_back, w.value_bytes) {
            (Some(value), None, None) => {
                if let Some(why) = relay_value_problem(&value) {
                    return Err(why);
                }
                RelayValue::Value(value)
            }
            (None, Some(why), Some(value_bytes)) => {
                if why == HeldBack::Size && value_bytes <= RELAY_VALUE_MAX_BYTES as u64 {
                    return Err("a value held back for its size is longer than 256 bytes");
                }
                RelayValue::HeldBack { why, value_bytes }
            }
            _ => {
                return Err(
                    "a relay setting carries a value, or held_back with value_bytes, and nothing else",
                );
            }
        };
        Ok(SettingsRelayRow {
            key: w.key,
            shown,
            scope: w.scope,
            revision: w.revision,
            applies: w.applies,
        })
    }
}

impl From<SettingsRelayRow> for SettingsRelayRowWire {
    fn from(r: SettingsRelayRow) -> Self {
        let (value, held_back, value_bytes) = match r.shown {
            RelayValue::Value(v) => (Some(v), None, None),
            RelayValue::HeldBack { why, value_bytes } => (None, Some(why), Some(value_bytes)),
        };
        SettingsRelayRowWire {
            key: r.key,
            value,
            held_back,
            value_bytes,
            scope: r.scope,
            revision: r.revision,
            applies: r.applies,
        }
    }
}

/// `hypervibe.settings-relay/1`: the effective settings a paired phone reads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SettingsRelayWire", into = "SettingsRelayWire")]
pub struct SettingsRelayDocument {
    /// The chain's revision.
    pub revision: u64,
    /// Whether the stored layers were read.
    pub stored_layers: StoredLayers,
    /// The settings, in strictly ascending key order.
    pub settings: BoundedVec<SettingsRelayRow, CONFIG_SHOW_SETTINGS_MAX>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsRelayWire {
    schema: String,
    revision: u64,
    stored_layers: StoredLayers,
    settings: BoundedVec<SettingsRelayRow, CONFIG_SHOW_SETTINGS_MAX>,
}

impl TryFrom<SettingsRelayWire> for SettingsRelayDocument {
    type Error = &'static str;

    fn try_from(w: SettingsRelayWire) -> Result<Self, Self::Error> {
        if w.schema != SETTINGS_RELAY_SCHEMA {
            return Err("not hypervibe.settings-relay/1");
        }
        if w.settings
            .iter()
            .zip(w.settings.iter().skip(1))
            .any(|(a, b)| a.key.as_str() >= b.key.as_str())
        {
            return Err("relay settings are in strictly ascending key order");
        }
        Ok(SettingsRelayDocument {
            revision: w.revision,
            stored_layers: w.stored_layers,
            settings: w.settings,
        })
    }
}

impl From<SettingsRelayDocument> for SettingsRelayWire {
    fn from(d: SettingsRelayDocument) -> Self {
        SettingsRelayWire {
            schema: SETTINGS_RELAY_SCHEMA.to_owned(),
            revision: d.revision,
            stored_layers: d.stored_layers,
            settings: d.settings,
        }
    }
}

/// One session as the relay road carries it: there is no workspace root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsRelayRow {
    /// The native session id.
    pub session: NativeSessionId,
    /// The custom name only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub name: Option<String>,
    /// Whether requests wait for the person; absent while no decisions
    /// index is composed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub attention: Option<Attention>,
    /// The registry's alias.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub alias: Option<String>,
    /// The kind of the last observation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub observed: Option<ObservationKind>,
    /// When the last observation happened.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub last_observed_unix_ms: Option<u64>,
    /// When the session was registered.
    pub registered_at_unix_ms: u64,
    /// The beta project label's text.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub project: Option<ProjectLabel>,
    /// When the session was archived; absent when it is not.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub archived_at_unix_ms: Option<u64>,
    /// The beta record's one revision; absent when the session has none.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub revision: Option<u64>,
}

/// `hypervibe.sessions-relay/1`: one page of the sessions a paired phone
/// reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SessionsRelayWire", into = "SessionsRelayWire")]
pub struct SessionsRelayDocument {
    /// When the page was read, by the service's clock.
    pub observed_at_unix_ms: u64,
    /// The rows, at most [`PAGE_MAX_ITEMS`].
    pub rows: BoundedVec<SessionsRelayRow, PAGE_MAX_ITEMS>,
    /// The distinct labels, in code-point order, at most [`RELAY_LABELS_MAX`].
    pub labels: BoundedVec<ProjectLabel, RELAY_LABELS_MAX>,
    /// `true` when more labels exist than `labels` lists.
    pub labels_cut: bool,
    /// The cursor of the next page; absent at the end.
    pub next: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionsRelayWire {
    schema: String,
    observed_at_unix_ms: u64,
    project_name_max_chars: u32,
    rows: BoundedVec<SessionsRelayRow, PAGE_MAX_ITEMS>,
    labels: BoundedVec<ProjectLabel, RELAY_LABELS_MAX>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    labels_cut: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    next: Option<String>,
}

impl TryFrom<SessionsRelayWire> for SessionsRelayDocument {
    type Error = &'static str;

    fn try_from(w: SessionsRelayWire) -> Result<Self, Self::Error> {
        if w.schema != SESSIONS_RELAY_SCHEMA {
            return Err("not hypervibe.sessions-relay/1");
        }
        if w.project_name_max_chars != PROJECT_NAME_MAX_CHARS {
            return Err("project_name_max_chars is 64");
        }
        if w.labels_cut == Some(false) {
            return Err("labels_cut is absent or true, never false");
        }
        if w.labels
            .iter()
            .zip(w.labels.iter().skip(1))
            .any(|(a, b)| a >= b)
        {
            return Err("relay labels are distinct and in code-point order");
        }
        Ok(SessionsRelayDocument {
            observed_at_unix_ms: w.observed_at_unix_ms,
            rows: w.rows,
            labels: w.labels,
            labels_cut: w.labels_cut == Some(true),
            next: w.next,
        })
    }
}

impl From<SessionsRelayDocument> for SessionsRelayWire {
    fn from(d: SessionsRelayDocument) -> Self {
        SessionsRelayWire {
            schema: SESSIONS_RELAY_SCHEMA.to_owned(),
            observed_at_unix_ms: d.observed_at_unix_ms,
            project_name_max_chars: PROJECT_NAME_MAX_CHARS,
            rows: d.rows,
            labels: d.labels,
            labels_cut: d.labels_cut.then_some(true),
            next: d.next,
        }
    }
}
