//! What the conversation record's word 4 admits (row 5a-7, the one record
//! revision; the coordinator's decision of 21 November 2026 on the schema
//! subset, option B, with rocket-review's conditions E1 to E4).
//!
//! Three lists, each read by the record step with no copy:
//!
//! * [`ABSENT_ONLY_MEMBERS`]: the members word 4 adds to existing types.
//!   Each is absent when there is no fact, never written as `null` (a
//!   present `null` is refused), and a record without it encodes byte for
//!   byte as before. These are the only optional members the conversation
//!   schema subset admits beyond its two older places (the initialize
//!   result's `schema` and the approval item's `withdrawn`), and the subset
//!   gate checks each one by its type, member and place.
//! * [`WORD4_VALUES`]: new values of required enums. They are no member, so
//!   they are no row of the members' table; an older reader refuses the value
//!   itself.
//! * [`WORD4_KINDS`]: new record kinds of the engine's journal. An older
//!   reader refuses the whole record.
//!
//! The record step raises a word-3 session to word 4 by compare-and-set
//! immediately before the first append that carries any listed member,
//! value or kind. An append that carries none of them leaves the word as it
//! is. No listed member or value sits on a record kind an older reader still
//! reads under the old word. A later addition is a later word: it needs its
//! own word step and its own decision row, never a new row here.

/// One member word 4 adds as absent-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbsentOnlyMember {
    /// The protocol document the type belongs to.
    pub document: &'static str,
    /// The type that holds the member, as the contract names it.
    pub type_name: &'static str,
    /// The member's wire name.
    pub member: &'static str,
    /// Where the object that holds the member sits inside the type's own
    /// exported schema, as a JSON pointer; empty for the type's root object.
    /// A type with no exported schema (the inference port's) has an empty
    /// pointer, and its row is read by its decoder only.
    pub pointer: &'static str,
    /// The record word that admits it.
    pub word: u32,
}

/// One new value of a required enum that word 4 admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListedValue {
    /// The enum, as the contract names it.
    pub type_name: &'static str,
    /// The value's wire spelling.
    pub value: &'static str,
    /// The record word that admits it.
    pub word: u32,
}

/// One new record kind of the engine's journal that word 4 admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListedKind {
    /// The record kind's name.
    pub kind: &'static str,
    /// The record word that admits it.
    pub word: u32,
}

/// The members word 4 adds as absent-only: eleven rows, the bound of the
/// decision row (the tool result's error flag has two stored carriers, the
/// Tool role and the tool-result part). A later member needs a later word.
pub const ABSENT_ONLY_MEMBERS: &[AbsentOnlyMember] = &[
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ResultRequest",
        member: "commission",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ResultRequest",
        member: "task",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ResultRequest",
        member: "instructions",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ResultRequest",
        member: "elapsed_ms",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ResultCost",
        member: "reason",
        pointer: "/oneOf/2/properties/body",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ResultCard",
        member: "recorded",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ToolBody",
        member: "origin",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "ToolBody",
        member: "operation",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name: "MessageBody",
        member: "attachments",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "hv.inference/1",
        type_name: "PromptRole::Tool",
        member: "is_error",
        pointer: "",
        word: 4,
    },
    AbsentOnlyMember {
        document: "hv.inference/1",
        type_name: "Part::ToolResult",
        member: "is_error",
        pointer: "",
        word: 4,
    },
];

/// The new values of required enums word 4 admits.
pub const WORD4_VALUES: &[ListedValue] = &[ListedValue {
    type_name: "TurnState",
    value: "cancelled",
    word: 4,
}];

/// The new engine record kinds word 4 admits.
pub const WORD4_KINDS: &[ListedKind] = &[ListedKind {
    kind: "turn_instructions",
    word: 4,
}];
