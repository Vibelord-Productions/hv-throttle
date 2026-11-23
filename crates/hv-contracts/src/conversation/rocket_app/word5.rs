//! What the conversation record's word 5 admits (integration's ruling on
//! G24, G25 and word 5 of 21 November 2026, and the input/pending form): one
//! raise, one decision row, readers first.
//!
//! The lists have the same three shapes as word 4's ([`super::word4`]), and
//! the record step reads them with no copy:
//!
//! * [`WORD5_MEMBERS`]: the members word 5 adds to existing types. Each is
//!   absent in a record written before word 5, is never written as `null`,
//!   and leaves a record without it byte-for-byte as before.
//! * [`WORD5_VALUES`]: new values of required enums.
//! * [`WORD5_KINDS`]: new record kinds of the engine's journal. Word 5 adds
//!   none.
//!
//! The record step raises a word-4 session to word 5 by compare-and-set
//! immediately before the first append that carries a listed member or
//! value. A word-3 session raises before a word-4 or a word-5 addition. An
//! append that carries none of them leaves the word unchanged. A later
//! addition needs a later word.
//!
//! `ErrorBody.detail` is a closed word keyed by the error's code
//! ([`super::item::ERROR_DETAILS`]). Both `MentionRef` members are named
//! `mention`, so `source` keeps its one meaning, an item id (Amendment 1 of
//! the ruling).
//!
//! Rows whose document is `engine record` are types of the engine's own
//! journal (hv-engine), not of the rocket.app/1 export. Their own decoder
//! reads them, and the schema subset gate does not.

pub use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The members word 5 adds as absent-only: eight rows, the decision row's
/// bound. A later member needs a later word.
pub const WORD5_MEMBERS: &[AbsentOnlyMember] = &[
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ErrorBody",
        member: "detail",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ToolBody",
        member: "refused_by",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ToolBody",
        member: "mention",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ApprovalBody",
        member: "summary_cut",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ApprovalBody",
        member: "answered_via",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ArtifactBody",
        member: "title",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ArtifactBody",
        member: "mention",
        pointer: "",
        word: 5,
    },
    AbsentOnlyMember {
        document: "engine record",
        type_name: "QueuedTurn",
        member: "principal",
        pointer: "",
        word: 5,
    },
];

/// The new values of required enums word 5 admits. The run receipt's
/// `NotSentCause` value `budget` is no row: the run receipt is assembled at
/// read time from journal records and is never itself stored in the journal.
pub const WORD5_VALUES: &[ListedValue] = &[ListedValue {
    type_name: "RefusedBeforeSend",
    value: "budget",
    word: 5,
}];

/// The new engine record kinds word 5 admits: none.
pub const WORD5_KINDS: &[ListedKind] = &[];
