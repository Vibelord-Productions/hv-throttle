//! What the conversation record's word 6 admits: integration's ruling on
//! G24, G25 and the next word (21 November 2026, with Amendment 1), and the
//! input/pending form. One raise, one decision row, readers first.
//!
//! The lists have the same three shapes as word 4's ([`super::word4`]), and
//! the record step reads them with no copy:
//!
//! * [`WORD6_MEMBERS`]: the members word 6 adds to existing types. Each is
//!   absent in a record written before word 6, is never written as `null`,
//!   and leaves a record without it byte-for-byte as before.
//! * [`WORD6_VALUES`]: new values of required enums.
//! * [`WORD6_KINDS`]: new record kinds of the engine's journal. Word 6 adds
//!   none.
//!
//! The number is 6 by the coordinator's ruling of 23 November 2026: the
//! VIBE-3682 unit's one member is word 5 and lands first, and a record word
//! is a maximum. The record step raises a session to word 6 by
//! compare-and-set immediately before the first append that carries a
//! listed member or value. A session at an older word raises before any
//! addition of a later word. An append that carries none of them leaves the
//! word unchanged. A later addition needs a later word.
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

/// The record word these lists admit.
pub const WORD: u32 = 6;

/// The members word 6 adds as absent-only: eight rows, the decision row's
/// bound. A later member needs a later word.
pub const WORD6_MEMBERS: &[AbsentOnlyMember] = &[
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ErrorBody",
        member: "detail",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ToolBody",
        member: "refused_by",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ToolBody",
        member: "mention",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ApprovalBody",
        member: "summary_cut",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ApprovalBody",
        member: "answered_via",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ArtifactBody",
        member: "title",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ArtifactBody",
        member: "mention",
        pointer: "",
        word: WORD,
    },
    AbsentOnlyMember {
        document: "engine record",
        type_name: "QueuedTurn",
        member: "principal",
        pointer: "",
        word: WORD,
    },
];

/// The new values of required enums word 6 admits. The run receipt's
/// `NotSentCause` value `budget` is no row: the run receipt is assembled at
/// read time from journal records and is never itself stored in the journal.
pub const WORD6_VALUES: &[ListedValue] = &[ListedValue {
    type_name: "RefusedBeforeSend",
    value: "budget",
    word: WORD,
}];

/// The new engine record kinds word 6 admits: none.
pub const WORD6_KINDS: &[ListedKind] = &[];
