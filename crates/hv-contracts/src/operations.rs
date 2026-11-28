//! `hypervibe.operations-readings/1`: Operations' readings on the wire, as
//! the read `command.operations.readings` answers them (VIBE-3445; the form
//! is defined here once, in integration's custody).
//!
//! One document holds the readings of the items one principal may see, at
//! one read. Each reading is the item's id, its scope when it has one, and
//! exactly one of a value in its kind's shape or `absent` with one of nine
//! closed codes and the owner's word. A reading may also carry the owner's
//! need mark (`needs_person`, written only when true) and when the owner
//! observed it (`observed_at_unix_ms`); a scope may name a conversation.
//! A reading may carry the owner's `title`, a figure its `unit` (a closed
//! word, [`Unit`]), and a state the owner's `word` for its key, so a
//! reader prints a figure in its unit and never bare.
//! Each was added in place under the pre-release rule (rows 5a-11 and
//! operations' wire labels of 21 November 2026): every
//! reader ships in the writer's release set, and a reading without them is
//! written byte for byte as before. The shape is the design system's
//! `OperationsReading` (design release 9.0.0, `components/index.d.ts`), so a
//! web module hands the readings to the design system's models unchanged.
//!
//! - **Closed.** Unknown members are refused at every level; the absent code
//!   is a closed set; a value is a figure, a state or a table, never free
//!   JSON. Series and streams are not in this version: no 9.0.0 surface
//!   draws a series item, and none draws a stream.
//! - **Bounded.** The whole document has a byte bound
//!   ([`MAX_DOCUMENT_BYTES`]) that [`decode`] enforces before it parses and
//!   [`encode`] before it answers; every list and every string has its own
//!   named bound below, a table cell's text a short one ([`CELL_TEXT_MAX`]).
//! - **Content-free by its producer.** The Operations registry refuses
//!   declarations that would carry content outside the owner's own members
//!   (OPS-NFR-03); this form carries what the registry admitted.
//!
//! The producer is the composing process (`hv-service`). It converts
//! `hv-operations`' checked readings to this form; `hv-operations` itself
//! takes no dependency (OPS-NFR-01).

use serde::{Deserialize, Serialize, Serializer};

pub mod schema;

use crate::ident::{BoundedVec, Label, Text, Token};

/// The schema id every document carries.
pub const SCHEMA: &str = "hypervibe.operations-readings/1";
/// The most readings one document holds.
pub const MAX_READINGS: usize = 256;
/// The longest item id, in bytes (`hv-operations`' `ItemId::MAX_LEN`).
pub const ID_MAX: usize = 128;
/// The longest state key, in bytes.
pub const KEY_MAX: usize = 64;
/// The most bytes one encoded document holds. A glance's twelve readings
/// take a few kilobytes; a larger answer is refused, never cut.
pub const MAX_DOCUMENT_BYTES: usize = 262_144;
/// The longest owner's word or state reason, in bytes.
pub const TEXT_MAX: usize = 4096;
/// The longest text of one table cell, in bytes: a word or a short line.
pub const CELL_TEXT_MAX: usize = 256;
/// The longest node or workspace name of a scope, in bytes.
pub const SCOPE_MAX: usize = 128;
/// The most rows one table value holds.
pub const MAX_ROWS: usize = 1000;
/// The most cells one table row holds.
pub const MAX_CELLS: usize = 32;

/// An item's id: the owner's namespace, one `/`, the owner's name.
pub type ItemId = Token<ID_MAX>;

/// The readings of one read.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "DocumentWire")]
pub struct ReadingsDocument {
    /// When the composing process made the read, in Unix milliseconds.
    pub read_at_unix_ms: u64,
    /// The readings, in the order the composing process gives them.
    pub readings: BoundedVec<Reading, MAX_READINGS>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentWire {
    schema: Token<64>,
    read_at_unix_ms: u64,
    readings: BoundedVec<Reading, MAX_READINGS>,
}

impl TryFrom<DocumentWire> for ReadingsDocument {
    type Error = &'static str;

    fn try_from(wire: DocumentWire) -> Result<Self, Self::Error> {
        if wire.schema.as_str() != SCHEMA {
            return Err("not a hypervibe.operations-readings/1 document");
        }
        Ok(Self {
            read_at_unix_ms: wire.read_at_unix_ms,
            readings: wire.readings,
        })
    }
}

/// The document as it is written: the schema id first, then its members.
#[derive(Serialize)]
struct DocumentOut<'a> {
    schema: &'static str,
    read_at_unix_ms: u64,
    readings: &'a BoundedVec<Reading, MAX_READINGS>,
}

impl Serialize for ReadingsDocument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        DocumentOut {
            schema: SCHEMA,
            read_at_unix_ms: self.read_at_unix_ms,
            readings: &self.readings,
        }
        .serialize(serializer)
    }
}

/// One reading of one item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ReadingWire", into = "ReadingWire")]
pub struct Reading {
    /// The item read.
    pub id: ItemId,
    /// What the reading is about, when the item names it.
    pub scope: Option<Scope>,
    /// The value, or why there is none.
    pub outcome: Outcome,
    /// Set for a live document past its bound: its age in milliseconds. The
    /// value is kept.
    pub stale_age_ms: Option<u64>,
    /// Whether the owner's state set marks this reading as asking a person
    /// to act. Only the owner's mark sets it, never a figure, an age or
    /// another item; it is written only when true.
    pub needs_person: bool,
    /// When the owner observed the value, in Unix milliseconds; `None` for
    /// a reading no owner observed.
    pub observed_at_unix_ms: Option<u64>,
    /// The owner's title for the item, for a person.
    pub title: Option<Label>,
    /// The unit a figure is written in; written only beside a figure or a
    /// partial, and always beside a partial.
    pub unit: Option<Unit>,
    /// What a figure, or a partial, stands for (OPS-FR-05); written only
    /// beside one of the two. `None` means not stated, never `measurement`.
    pub standing: Option<Standing>,
    /// Beside `absent` `not_measured` only: the part of a sum that could be
    /// counted, and how many parts could not. It is never a figure: a reader
    /// writes it as "at least" its counted part (OPS-FR-03).
    /// Its standing, when stated, is `measurement`: an "at least" sum is never
    /// a target or a limit (integration, 23 November 2026).
    pub partial: Option<Partial>,
}

/// A value, or why there is none: exactly one of the two members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The value, in the item's kind's shape.
    Value(Value),
    /// The reason there is no value.
    Absent(Absent),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadingWire {
    id: ItemId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    absent: Option<Absent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stale_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    needs_person: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<Label>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unit: Option<Unit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    standing: Option<Standing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    partial: Option<Partial>,
}

impl TryFrom<ReadingWire> for Reading {
    type Error = &'static str;

    fn try_from(wire: ReadingWire) -> Result<Self, Self::Error> {
        let outcome = match (wire.value, wire.absent) {
            (Some(value), None) => Outcome::Value(value),
            (None, Some(absent)) => Outcome::Absent(absent),
            (Some(_), Some(_)) => return Err("a reading holds a value or absent, not both"),
            (None, None) => return Err("a reading holds a value or absent"),
        };
        let needs_person = match wire.needs_person {
            None => false,
            Some(true) => true,
            Some(false) => return Err("needs_person is written only when true"),
        };
        let figure = matches!(&outcome, Outcome::Value(value) if value.is_figure());
        if let Some(partial) = &wire.partial {
            match &outcome {
                Outcome::Value(_) => {
                    return Err("a partial is written beside absent, never a value");
                }
                Outcome::Absent(absent) if absent.code != AbsentCode::NotMeasured => {
                    return Err("a partial is written only beside not_measured");
                }
                Outcome::Absent(_) => {}
            }
            if partial.uncounted == 0 {
                return Err("a partial leaves something uncounted; a whole sum is a figure");
            }
            if wire.unit.is_none() {
                return Err("a partial carries its unit");
            }
            if wire
                .standing
                .is_some_and(|standing| standing != Standing::Measurement)
            {
                return Err("a partial stands only as a measurement");
            }
        }
        let partial = wire.partial.is_some();
        if wire.unit.is_some() && !figure && !partial {
            return Err("unit is written only beside a figure or a partial");
        }
        if wire.standing.is_some() && !figure && !partial {
            return Err("standing is written only beside a figure or a partial");
        }
        Ok(Self {
            id: wire.id,
            scope: wire.scope,
            outcome,
            stale_age_ms: wire.stale_age_ms,
            needs_person,
            observed_at_unix_ms: wire.observed_at_unix_ms,
            title: wire.title,
            unit: wire.unit,
            standing: wire.standing,
            partial: wire.partial,
        })
    }
}

impl From<Reading> for ReadingWire {
    fn from(reading: Reading) -> Self {
        let (value, absent) = match reading.outcome {
            Outcome::Value(value) => (Some(value), None),
            Outcome::Absent(absent) => (None, Some(absent)),
        };
        Self {
            id: reading.id,
            scope: reading.scope,
            value,
            absent,
            stale_age_ms: reading.stale_age_ms,
            needs_person: reading.needs_person.then_some(true),
            observed_at_unix_ms: reading.observed_at_unix_ms,
            title: reading.title,
            unit: reading.unit,
            standing: reading.standing,
            partial: reading.partial,
        }
    }
}

/// What a reading is about: the node, the workspace or the conversation it
/// names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// The node, by the name its owner publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<Text<SCOPE_MAX>>,
    /// The workspace, by its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<Text<SCOPE_MAX>>,
    /// The conversation, by its id: for a fact of one conversation, such as
    /// an update that a restart of this session finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<Token<SCOPE_MAX>>,
}

/// Why a reading has no value: the contract's nine closed codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsentCode {
    /// No source is registered in this installation or profile.
    NoSource,
    /// No command of this version serves the read.
    NotServed,
    /// The source did not answer within its bound.
    NoReading,
    /// The answer could not be read, or did not have the declared shape.
    Unreadable,
    /// No instrument produced the value.
    NotMeasured,
    /// The viewer's right is not known yet.
    AccessNotVerified,
    /// The viewer may not see the item, and named it.
    NotVisible,
    /// The value is larger than its kind allows.
    OverBound,
    /// The read was not allowed, or the source refused it.
    Refused,
}

impl AbsentCode {
    /// Every code, in the contract's order.
    pub const ALL: [Self; 9] = [
        Self::NoSource,
        Self::NotServed,
        Self::NoReading,
        Self::Unreadable,
        Self::NotMeasured,
        Self::AccessNotVerified,
        Self::NotVisible,
        Self::OverBound,
        Self::Refused,
    ];
}

crate::model::wire_enum! {
    /// What a figure stands for (OPS-FR-05: "A figure that can be mistaken
    /// for a limit must carry its standing"). A reading without it states
    /// none; a reader never takes its absence for `measurement`.
    pub enum Standing {
        /// A value an instrument or an owner's record measured. A reader may
        /// claim it happened; it is not a limit.
        Measurement = "measurement",
        /// A target that already stands. A reader may name it a target,
        /// never a limit.
        ExistingTarget = "existing_target",
        /// A target proposed and not adopted: "A proposed target is never
        /// drawn as a limit." A reader names it proposed.
        ProposedTarget = "proposed_target",
        /// A limit a release or a setting adopted. A reader may name it a
        /// limit.
        AdoptedLimit = "adopted_limit",
    }
}

/// The counted part of a sum that cannot be stated whole, beside `absent`
/// `not_measured` (integration, 23 November 2026). `counted` is in the
/// reading's unit and is never negative; `uncounted` is at least 1, or the
/// sum would be whole and written as a figure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partial {
    /// The sum of the parts that could be counted, in the reading's unit.
    pub counted: u64,
    /// How many parts could not be counted.
    pub uncounted: u32,
}

/// A reading with no value.
/// The unit a figure is written in, named in its small part so every value
/// is a whole number. The one source of the unit words (integration, 21
/// November 2026): `hv-operations`' `registry::DRAWN_UNITS` stays equal to
/// [`Unit::ALL`] by a test in `hv-service`, which links both crates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    /// A count of things.
    Count,
    /// Milliseconds.
    Ms,
    /// Bytes.
    Bytes,
    /// Millionths of a US dollar.
    MicroUsd,
    /// Hundredths of a percent.
    CentiPercent,
    /// Model tokens.
    Tokens,
}

impl Unit {
    /// Every unit, in `DRAWN_UNITS`' order.
    pub const ALL: [Self; 6] = [
        Self::Count,
        Self::Ms,
        Self::Bytes,
        Self::MicroUsd,
        Self::CentiPercent,
        Self::Tokens,
    ];

    /// The unit's wire word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Ms => "ms",
            Self::Bytes => "bytes",
            Self::MicroUsd => "micro_usd",
            Self::CentiPercent => "centi_percent",
            Self::Tokens => "tokens",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Absent {
    /// The closed code.
    pub code: AbsentCode,
    /// The owner's own word, shown after the code's ruled form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word: Option<Text<TEXT_MAX>>,
}

/// A value in one kind's shape. The JSON form tells the kinds apart: a
/// figure is a number, a state an object with `key`, a table an object with
/// `rows`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    /// One whole number in the item's unit's small part.
    Figure(i64),
    /// A key of the item's closed set.
    State(StateValue),
    /// Declared columns' cells, bounded rows.
    Table(TableValue),
}

impl Value {
    /// Whether the value is a figure, the one kind a unit may stand beside.
    fn is_figure(&self) -> bool {
        matches!(self, Self::Figure(_))
    }
}

/// A state reading.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateValue {
    /// The key.
    pub key: Token<KEY_MAX>,
    /// The reason, when the key is not the good state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Text<TEXT_MAX>>,
    /// When the state began, in Unix milliseconds on the owner's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix_ms: Option<u64>,
    /// The owner's word for the key, for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word: Option<Label>,
}

/// A table reading.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableValue {
    /// The rows, one cell per declared column.
    pub rows: BoundedVec<BoundedVec<Cell, MAX_CELLS>, MAX_ROWS>,
    /// Whether the source holds more rows than these.
    #[serde(default, skip_serializing_if = "is_false")]
    pub more: bool,
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

/// One cell of a table row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Cell {
    /// A whole number: a number column's value, or a time in milliseconds.
    Number(i64),
    /// Text: a text column's value, or a state column's key.
    Text(Text<CELL_TEXT_MAX>),
    /// No value in this cell, and why. Never a zero.
    Absent(CellAbsent),
}

/// An absent cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellAbsent {
    /// The closed code.
    pub absent: AbsentCode,
}

/// Why a document could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReadingsError {
    /// More than [`MAX_DOCUMENT_BYTES`] bytes.
    #[error("a readings document of {len} bytes exceeds the {max}-byte bound")]
    TooLarge {
        /// The length.
        len: usize,
        /// The bound, [`MAX_DOCUMENT_BYTES`].
        max: usize,
    },
    /// Not the document's shape, or a member over its bound.
    #[error("not a hypervibe.operations-readings/1 document: {detail}")]
    Decode {
        /// Serde's message.
        detail: String,
    },
    /// The document could not be written.
    #[error("a readings document could not be encoded: {detail}")]
    Encode {
        /// Serde's message.
        detail: String,
    },
}

/// Decode a document of at most [`MAX_DOCUMENT_BYTES`] bytes. A longer input
/// is refused before it is parsed.
pub fn decode(bytes: &[u8]) -> Result<ReadingsDocument, ReadingsError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(ReadingsError::TooLarge {
            len: bytes.len(),
            max: MAX_DOCUMENT_BYTES,
        });
    }
    serde_json::from_slice(bytes).map_err(|error| ReadingsError::Decode {
        detail: error.to_string(),
    })
}

/// Encode a document as compact JSON within [`MAX_DOCUMENT_BYTES`].
pub fn encode(document: &ReadingsDocument) -> Result<Vec<u8>, ReadingsError> {
    let bytes = serde_json::to_vec(document).map_err(|error| ReadingsError::Encode {
        detail: error.to_string(),
    })?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(ReadingsError::TooLarge {
            len: bytes.len(),
            max: MAX_DOCUMENT_BYTES,
        });
    }
    Ok(bytes)
}
