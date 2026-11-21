//! The instructions a turn ran under (row 5b-7, Rocket!'s instructions
//! design, I3, I5 and I11; row 5a-7's record word 4, R1 and R2).
//!
//! At each turn's start the engine reads every instruction source once,
//! composes the text from the applied ones in a fixed order, and records a
//! `turn_instructions` record in the turn's opening unit: per source, its
//! name and its state, and the digest of the whole composed text. Under a
//! commission the same record is the run attempt's seal, and the Result card
//! names it ([`super::result::ResultRequest::instructions`]). The record
//! holds no instruction text: a reader names which instructions ran, never
//! what they said.
//!
//! "None" and "off" are different words: a person must be able to tell "I
//! switched it off" from "there is none". A source that is not applied says
//! why, with one closed word.
//!
//! The engine record's arm in the session journal is a reader of this type
//! (record-format's, in hv-engine); a journal that may hold it carries the
//! session record's word 4, so an older build refuses it at open by naming
//! the schema, never mid-decode.

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Digest, Label, Revision};
use crate::model::wire_enum;

/// The most sources one record names.
pub const INSTRUCTION_SOURCES_MAX: usize = 16;

/// The digest of the whole composed instruction text, the bytes the model
/// service was sent: the ONE named type for it, which the turn's record, the
/// run attempt's seal and the graph's later fact all carry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InstructionsDigest(pub Digest);

/// The engine's `turn_instructions` record: the instructions one turn (or,
/// under a commission, one run attempt) ran under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnInstructions {
    /// The digest of the composed text. When no source is applied, nothing
    /// is sent, and this is the digest of the empty text.
    pub composed: InstructionsDigest,
    /// Every source the engine read, in the fixed order it composes them.
    pub sources: BoundedVec<InstructionSourceRecord, INSTRUCTION_SOURCES_MAX>,
}

wire_enum! {
    /// Where an instruction comes from, in the fixed order of I2.
    pub enum InstructionSource {
        /// The person's own document, one for the account.
        Personal = "personal",
        /// A project folder's instruction file, applied only with a person's
        /// yes bound to its digest.
        Folder = "folder",
        /// A package's fragment: declared, not applied by a 0.7 build.
        Package = "package",
    }
}

/// One source the engine read at the turn's start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionSourceRecord {
    /// The kind of source.
    pub source: InstructionSource,
    /// Its name: `personal`, a folder file's workspace-relative path, or a
    /// package's id.
    pub name: Label,
    /// Its state at the turn's start.
    pub state: InstructionState,
}

/// A source's state at the turn's start (I3), adjacently tagged (`kind`,
/// `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum InstructionState {
    /// Applied: its text is part of the composed text.
    Applied {
        /// The digest of the source's text as it was composed.
        digest: Digest,
        /// The person's document's revision; `null` for a source with no
        /// revision (a folder's file is named by its digest).
        #[serde(deserialize_with = "crate::ident::nullable")]
        revision: Option<Revision>,
    },
    /// The person switched it off.
    Off {},
    /// No such document exists (`none`).
    #[serde(rename = "none")]
    NoDocument {},
    /// Present, and not applied, for one reason.
    NotApplied {
        /// Why.
        reason: NotAppliedReason,
    },
}

wire_enum! {
    /// Why a present source was not applied (I3).
    pub enum NotAppliedReason {
        /// The folder's file at this digest has no person's yes.
        NoYes = "no_yes",
        /// The workspace is not trusted: a person decided no.
        Untrusted = "untrusted",
        /// No trust decision for the workspace yet: never asked is not no.
        Undecided = "undecided",
        /// The source is over its bound.
        OverBound = "over_bound",
        /// The source could not be read.
        Unreadable = "unreadable",
        /// A package's fragment: declared, not applied by this build.
        DeclaredOnly = "declared_only",
        /// The guarded setting does not offer it.
        NotOffered = "not_offered",
    }
}
